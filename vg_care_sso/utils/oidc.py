"""Verify the tokens the browser received from the SSO provider.

The browser runs the authorization-code flow with PKCE against a public client and posts
the resulting ID token and access token here. Both must be signed by the issuer's keys,
issued by the configured issuer, unexpired, and meant for CARE's client; the ID token must
carry the nonce the browser generated. Nothing else from the request is trusted.
"""

import json

import jwt
from django.core.cache import cache
from rest_framework.exceptions import AuthenticationFailed

from vg_care_sso.settings import plugin_settings

ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


class SSOConfigError(Exception):
    pass


_JWKS_CLIENTS: dict[str, jwt.PyJWKClient] = {}


def _jwks_client(url: str) -> jwt.PyJWKClient:
    """One client per URL for the process, so signing keys stay cached between requests."""
    if url not in _JWKS_CLIENTS:
        _JWKS_CLIENTS[url] = jwt.PyJWKClient(url, cache_keys=True, lifespan=600)
    return _JWKS_CLIENTS[url]


class Verifier:
    def __init__(self):
        if not plugin_settings.SSO_ISSUER or not plugin_settings.SSO_CLIENT_ID:
            msg = "SSO_ISSUER and SSO_CLIENT_ID must be configured"
            raise SSOConfigError(msg)
        self.issuer = plugin_settings.SSO_ISSUER.rstrip("/")
        self.client_id = plugin_settings.SSO_CLIENT_ID
        self.leeway = plugin_settings.SSO_LEEWAY

    @property
    def jwks(self):
        url = (
            plugin_settings.SSO_JWKS_URL
            or f"{self.issuer}/protocol/openid-connect/certs"
        )
        return _jwks_client(url)

    def _key(self, token):
        try:
            return self.jwks.get_signing_key_from_jwt(token).key
        except jwt.exceptions.PyJWKClientError as e:
            raise AuthenticationFailed("Could not verify the SSO token") from e

    def verify_id_token(self, token: str, nonce: str) -> dict:
        try:
            claims = jwt.decode(
                token,
                self._key(token),
                algorithms=ALGORITHMS,
                audience=self.client_id,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.InvalidTokenError as e:
            raise AuthenticationFailed("Invalid SSO ID token") from e
        if not nonce or claims.get("nonce") != nonce:
            raise AuthenticationFailed("SSO nonce mismatch")
        self._once(claims)
        return claims

    def verify_access_token(self, token: str, subject: str) -> dict:
        try:
            claims = jwt.decode(
                token,
                self._key(token),
                algorithms=ALGORITHMS,
                issuer=self.issuer,
                leeway=self.leeway,
                # Keycloak access tokens name the client in `azp`, not `aud`.
                options={"require": ["exp", "iss", "sub"], "verify_aud": False},
            )
        except jwt.InvalidTokenError as e:
            raise AuthenticationFailed("Invalid SSO access token") from e
        if claims.get("azp") != self.client_id or claims.get("sub") != subject:
            raise AuthenticationFailed("SSO access token was not issued to CARE")
        return claims

    def _once(self, claims):
        """Refuse a second sign-in with the same ID token."""
        marker = (
            claims.get("jti")
            or f"{claims['sub']}:{claims['iat']}:{claims.get('nonce')}"
        )
        ttl = max(int(claims["exp"]) - int(claims["iat"]), 60) + self.leeway
        if not cache.add(f"vg_care_sso:used:{marker}", 1, timeout=ttl):
            raise AuthenticationFailed("This SSO sign-in was already used")


def client_roles(access_claims: dict, client_id: str) -> list[str]:
    return list(
        ((access_claims.get("resource_access") or {}).get(client_id) or {}).get("roles")
        or []
    )


def designation_role(care_role: str, claims: dict) -> str | None:
    """The CARE role that replaces `care_role` for the user's `designation` claim, if any."""
    raw = plugin_settings.SSO_DESIGNATION_ROLE_MAP
    mapping = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(mapping, dict):
        msg = "SSO_DESIGNATION_ROLE_MAP must be a JSON object"
        raise SSOConfigError(msg)
    held = claims.get("designation") or []
    held = [held] if isinstance(held, str) else held
    by_designation = mapping.get(care_role) or {}
    return next((by_designation[d] for d in held if d in by_designation), None)


def department_ids(claims: dict) -> set[str]:
    """Every `attrs.dept_id` in `group_details`, at any depth.

    vg_sso's mapper emits a tree (`[{"name": "Departments", "grps": [{"name": ...,
    "attrs": {"dept_id": [...]}}]}]`); its docs show a flat list with `path`. Accept both.
    """
    ids = set()
    stack = list(claims.get("group_details") or [])
    while stack:
        group = stack.pop()
        if not isinstance(group, dict):
            continue
        for value in (group.get("attrs") or {}).get("dept_id") or []:
            ids.add(str(value))
        stack.extend(group.get("grps") or [])
    return ids


def role_map() -> dict[str, str]:
    raw = plugin_settings.SSO_ROLE_MAP
    mapping = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(mapping, dict):
        msg = "SSO_ROLE_MAP must be a JSON object"
        raise SSOConfigError(msg)
    return mapping
