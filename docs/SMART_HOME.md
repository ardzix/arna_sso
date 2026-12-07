# Arna Smart Home resource integration

The registered browser client is `arna-smart-home`. S256 PKCE and an exact registered callback are mandatory. Its code exchange issues RS256 access proof for audience `arna-smart-home`, subject, organization and one verified tenant, plus an opaque Smart Home refresh credential. The active organization and optional active tenant come from central SSO. SSO checks ArnaSite's authoritative tenant directory before selecting the workspace. An organization with several workspaces needs an authorized active selection. The verified workspace comes from SSO context. The one-time code is consumed atomically with creation of the refresh family.

Only the actual organization owner or an explicitly assigned IAM `smart_home.home.create` permission can create a product Home. Other product roles and device grants remain in Smart Home's organization+tenant-scoped HomeAccess/DeviceAccess; central membership is not duplicated there. The permission catalog is seeded without automatic member grants, including organizations created after this change.

The resource proof omits the central SimpleJWT user-lookup claim, so it cannot be replayed as a central bearer session when a legacy authenticator does not enforce audience. Configuring the central user-lookup claim to overlap the resource identity/security claims fails issuance closed. A regression test checks central authorize rejects the otherwise valid resource proof.

## Resource session refresh

Code exchange and refresh return `access`, `token_type`, `expires_in`, `refresh`, `refresh_expires_in`, `refresh_request_id`, and `session_context`. The Smart Home BFF keeps the pair and request ID in its sealed `HttpOnly` session. Access lasts up to five minutes. The refresh family expires no later than seven days after the original exchange and ends sooner if the attached central browser session expires. Each refresh checks the active user, original organization membership and selected tenant against ArnaSite, callback registration and any attached central browser session. Permissions are recomputed for every proof.

`session_context` is an opaque marker derived under an independent key label from the verified user, organization and tenant. It stays stable across reauthentication in the same workspace and changes with any of those identifiers. The BFF can bind a form draft to this marker and compare it to the current sealed session before forwarding a write. Authorization still uses the signed access proof and current server-side permissions.

`POST /api/auth/sso/refresh/` accepts `client_id`, `refresh` and `request_id`. Use the exact `refresh_request_id` from the current generation. Each success issues the next opaque credential and request ID under a database lock. Parallel requests with the same old pair can receive the same current successor for up to 15 seconds. A canonical retry outside the window, or one whose successor has already rotated, returns `409 refresh_retry_stale`. A different request ID on a spent credential revokes the entire family and returns 401. A directory outage returns 503 and leaves the current credential available for retry.

`POST /api/auth/sso/revoke/` accepts `client_id` and `refresh`. A current or previously rotated credential can revoke its own family. A well-formed unknown or already revoked credential also returns `200 {"revoked": true}`. Revocation stops new proof issuance. Previously issued access proof expires within its original five-minute limit. The database stores only hashes of the opaque credentials and request IDs. Retry credentials are derived from the presented pair and a domain-separated server key. Successful exchanges remove a bounded batch of expired families and their credentials. The generic central token refresh endpoint rejects Smart Home's opaque credential.

`POST /api/v1/smart-home/membership/` is a server-only current membership lookup. A dedicated service token must have audience `arna-sso-smart-home`, exactly scope `sso.smart_home.membership`, type/principal `service`, and an active unchanged ServiceAccount. The endpoint verifies current user activation, organization membership and ArnaSite tenant ownership, returns only identity fields plus `active`, and does not cache membership decisions. Optional service org/tenant boundaries are enforced. A revoked user is inactive; upstream directory failure is 503, never a positive proof. The Smart Home backend performs lookup on protected operations and before queued dispatch, with request-only memoization for repeated reads in the same response.

Operator registration is explicit and idempotent:

```sh
python manage.py register_smart_home \
  --callback https://REVIEWED_FRONTEND_DOMAIN/auth/callback \
  --organization VERIFIED_ORGANIZATION_UUID --tenant VERIFIED_TENANT_UUID \
  --credential-output /APPROVED_SECRET_STAGING/smart-home-membership.env
```

Use `--global-service` instead of `--organization` only for a reviewed platform service that must verify several tenants. Do not provision a new frontend secret per tenant. Existing credentials are never rotated or reactivated by the command, output files are never overwritten, and credentials are not printed. Put generated values into the approved backend secret store, register issuer/public key/JWKS and API audience, and verify the real HTTPS browser flow before release. `SMART_HOME_ARNASITE_TENANTS_URL` configures the authoritative directory; production requires HTTPS. `SMART_HOME_MEMBERSHIP_RATE` defaults to `600/min` per dedicated service.

The original Smart Home proof and membership release is recorded in PR 28. Refresh adds the `authentication.0019_smart_home_refresh` migration. The release must apply the migration before accepting refresh traffic. PostgreSQL tests use generated RSA keys and synthetic users, with ArnaSite mocked explicitly.
