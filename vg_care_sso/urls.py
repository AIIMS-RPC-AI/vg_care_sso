"""URL routes.

Core mounts this module at /api/vg_care_sso/ via the PLUGIN_APPS loop in
config/urls.py. Do not repeat that prefix here.

Routes under `otp/` are for the patient portal (OTP-authenticated, phone-number scoped).
Keep them read-mostly. See the care-auth-contexts skill.
"""

from django.urls import path
from rest_framework.routers import DefaultRouter

from vg_care_sso.viewsets.config import ConfigView
from vg_care_sso.viewsets.token import SSOTokenView

router = DefaultRouter()
# router.register("things", ThingViewSet, basename="sso-thing")
# router.register("otp/things", OTPThingViewSet, basename="otp-sso-thing")

urlpatterns = [
    *router.urls,
    path("config/", ConfigView.as_view(), name="vg_care_sso-config"),
    path("token/", SSOTokenView.as_view(), name="vg_care_sso-token"),
]
