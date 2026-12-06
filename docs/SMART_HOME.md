# Arna Smart Home resource integration

The registered browser client is `arna-smart-home`. S256 PKCE and an exact registered callback are mandatory. Its code exchange issues RS256 access-only proof for audience `arna-smart-home`, `sub`, `organization_id`, and one verified `tenant_id`. The active organization and optional active tenant come from central SSO, then ArnaSite's tenant directory is checked server-side. If multiple workspaces exist without an authorized active selection, login is rejected until the user selects one. Browser-supplied role, organization and tenant fields cannot override proof. The one-time code is atomically consumed only after verification succeeds.

Only the actual organization owner or an explicitly assigned IAM `smart_home.home.create` permission can create a product Home. Other product roles and device grants remain in Smart Home's organization+tenant-scoped HomeAccess/DeviceAccess; central membership is not duplicated there. The permission catalog is seeded without automatic member grants, including organizations created after this change.

The resource proof omits the central SimpleJWT user-lookup claim, so it cannot be replayed as a central bearer session when a legacy authenticator does not enforce audience. Configuring the central user-lookup claim to overlap the resource identity/security claims fails issuance closed. A regression test checks central authorize rejects the otherwise valid resource proof.

`POST /api/v1/smart-home/membership/` is a server-only current membership lookup. A dedicated service token must have audience `arna-sso-smart-home`, exactly scope `sso.smart_home.membership`, type/principal `service`, and an active unchanged ServiceAccount. The endpoint verifies current user activation, organization membership and ArnaSite tenant ownership, returns only identity fields plus `active`, and does not cache membership decisions. Optional service org/tenant boundaries are enforced. A revoked user is inactive; upstream directory failure is 503, never a positive proof. The Smart Home backend performs lookup on protected operations and before queued dispatch, with request-only memoization for repeated reads in the same response.

Operator registration is explicit and idempotent:

```sh
python manage.py register_smart_home \
  --callback https://REVIEWED_FRONTEND_DOMAIN/auth/callback \
  --organization VERIFIED_ORGANIZATION_UUID --tenant VERIFIED_TENANT_UUID \
  --credential-output /APPROVED_SECRET_STAGING/smart-home-membership.env
```

Use `--global-service` instead of `--organization` only for a reviewed platform service that must verify several tenants. Do not provision a new frontend secret per tenant. Existing credentials are never rotated or reactivated by the command, output files are never overwritten, and credentials are not printed. Put generated values into the approved backend secret store, register issuer/public key/JWKS and API audience, and verify the real HTTPS browser flow before release. `SMART_HOME_ARNASITE_TENANTS_URL` configures the authoritative directory; production requires HTTPS. `SMART_HOME_MEMBERSHIP_RATE` defaults to `600/min` per dedicated service.

Implementation is on the isolated `feat/smart-home-resource` worktree branch from upstream `95998ca5c0986dd131eb3e076ef5a530f541053b`; original checkout was left unchanged. No production callback, service account, token signing key, or deployment was changed during implementation. PostgreSQL test evidence uses generated RSA keys and synthetic users, with the external directory mocked explicitly. This proves the issuance and revocation code locally; it is not evidence that the hosted SSO has been upgraded.
