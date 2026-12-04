from django.utils.timezone import localtime, now
from pydantic import BaseModel, Field, ValidationError
from rest_framework import exceptions
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from care.users.models import User
from config.ratelimit import ratelimit
from vg_care_sso.settings import plugin_settings
from vg_care_sso.utils.oidc import Verifier, client_roles
from vg_care_sso.utils.provision import (
    care_role_for,
    get_or_create_user,
    sync_departments,
)


class SSOTokenRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=20000)
    access_token: str = Field(min_length=20, max_length=20000)
    nonce: str = Field(min_length=16, max_length=256)


class SSOTokenView(APIView):
    """Exchange tokens from the SSO provider for a CARE session.

    The browser has already completed the authorization-code + PKCE flow. This view
    trusts nothing it is sent: both tokens are verified against the issuer's keys.
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        if not plugin_settings.SSO_ENABLED:
            raise exceptions.NotFound
        if ratelimit(request, "care-sso-token", ["ip"]):
            raise exceptions.Throttled
        try:
            body = SSOTokenRequest(**request.data)
        except ValidationError as e:
            raise exceptions.ValidationError("Invalid SSO sign-in request") from e

        verifier = Verifier()
        id_claims = verifier.verify_id_token(body.id_token, body.nonce)
        access_claims = verifier.verify_access_token(
            body.access_token, id_claims["sub"]
        )
        expiry = access_claims.get("account_expiry") or id_claims.get("account_expiry")
        if isinstance(expiry, dict) and expiry.get("expired"):
            raise exceptions.PermissionDenied("The SSO account has expired")

        # ABAC claims may sit in either token depending on mapper settings.
        claims = {**access_claims, **id_claims}
        if not claims.get("group_details"):
            claims["group_details"] = access_claims.get("group_details")
        role = care_role_for(client_roles(access_claims, verifier.client_id), claims)

        user = get_or_create_user(verifier.issuer, claims, role)
        if plugin_settings.SSO_DEPARTMENT_SYNC:
            sync_departments(user, claims, role)

        refresh = RefreshToken.for_user(user)
        User.objects.filter(id=user.id).update(last_login=localtime(now()))
        return Response({"access": str(refresh.access_token), "refresh": str(refresh)})
