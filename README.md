# vg_care_sso

Sign in to CARE through an OpenID Connect provider (built for the vg_sso Keycloak), with
department and role sync from the token. The frontend half is `care_fe/apps/vg_care_sso_fe`, which
needs care_fe's `loginProviders` and `publicRoutes` manifest fields
(branch `vg/core` in the care_fe fork).

## Flow

1. The login card shows "Sign in with SSO" (`GET /api/vg_care_sso/config/`, public).
2. The browser runs authorization code + PKCE (S256) against a **public** Keycloak client, with
   `state` and `nonce`, and returns to `/public/sso/callback`.
3. The browser posts the ID token, access token and nonce to `POST /api/vg_care_sso/token/`.
4. The backend verifies both tokens against the issuer's JWKS: signature, `iss`, ID-token `aud`,
   access-token `azp`, `exp`, nonce, the same `sub` in both, and single use. It refuses an expired
   vg_sso account (`account_expiry.expired`).
5. It finds the CARE user by `(issuer, sub)`. On first sign-in it links a same-username CARE user
   (never a superuser) or creates one with an unusable password.
6. It syncs department memberships. Every `group_details … attrs.dept_id` matches facility
   organisations whose `metadata.hmis_dept_id` is the same, with the CARE role mapped from
   `resource_access.<client>.roles`. Only memberships this plugin created are ever removed.
7. It returns CARE's own JWT pair. Everything after that is ordinary CARE.

## Settings (`ADDITIONAL_PLUGS` configs or environment)

| Key | Default | Meaning |
| --- | --- | --- |
| `SSO_ISSUER` | — | Issuer URL exactly as in the tokens' `iss` |
| `SSO_CLIENT_ID` | — | The public PKCE client registered for CARE |
| `SSO_JWKS_URL` | issuer's `/protocol/openid-connect/certs` | Set it when the backend reaches Keycloak by another host |
| `SSO_SCOPE` | `openid profile email` | Requested scopes |
| `SSO_LABEL` | `Sign in with SSO` | Button text |
| `SSO_CREATE_USERS` | `True` | Create users on first sign-in |
| `SSO_LINK_EXISTING_USERS` | `True` | Link a first-time identity to a same-username user |
| `SSO_DEPARTMENT_SYNC` | `True` | Sync department memberships at every sign-in |
| `SSO_ROLE_MAP` | `{"doctor":"Doctor","nurse":"Nurse","staff":"Staff"}` | Client role → CARE role; earlier entries win |
| `SSO_DEFAULT_ROLE` | `""` | Role for departments when no client role maps; empty means no membership |
| `SSO_DESIGNATION_ROLE_MAP` | `{}` | CARE role → {`designation` claim → CARE role that replaces it}. AIIMS: `{"Doctor": {"Professor": "Faculty", …}}` for the four Professor grades, so faculty publish their own departments' forms (Faculty comes from `vg_care_qgov`). Needs vg_sso's `detail-profile` scope in `SSO_SCOPE` |

## Known limits

- **CARE's own 2FA is bypassed for SSO users.** The provider's second factor (vg_sso's SMS OTP)
  applies instead.
- **Signing out of CARE doesn't end the Keycloak session**, so the next "Sign in with SSO" is
  silent.
- **Department sync runs only at sign-in.** A department change in vg_sso takes effect at the
  user's next sign-in.

## Development

See `ohc_plans/dev/care.plugins.yml` (mounts and registers the plugin) and
`ohc_plans/dev/seed_vg_sso_care.sh` (local client and synthetic test user). Tests:

```bash
docker exec -w /app care-backend-1 python manage.py test vg_care_sso.tests.test_token --keepdb
```
