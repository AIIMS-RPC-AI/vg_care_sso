from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from vg_care_sso.settings import plugin_settings


class ConfigView(APIView):
    """Client-safe configuration for the sign-in button. Read before anyone is logged in.

    Only public values: the issuer and a public (PKCE) client id are not secrets.
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        issuer = plugin_settings.SSO_ISSUER.rstrip("/")
        enabled = bool(
            plugin_settings.SSO_ENABLED and issuer and plugin_settings.SSO_CLIENT_ID
        )
        if not enabled:
            return Response({"enabled": False})
        return Response(
            {
                "enabled": True,
                "issuer": issuer,
                "client_id": plugin_settings.SSO_CLIENT_ID,
                "scope": plugin_settings.SSO_SCOPE,
                "label": plugin_settings.SSO_LABEL,
                "authorization_endpoint": f"{issuer}/protocol/openid-connect/auth",
                "token_endpoint": f"{issuer}/protocol/openid-connect/token",
                "end_session_endpoint": f"{issuer}/protocol/openid-connect/logout",
            }
        )
