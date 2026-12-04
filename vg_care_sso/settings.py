"""Plugin settings.

Resolution order for every key:
    settings.PLUGIN_CONFIGS["vg_care_sso"][key]  →  environment variable  →  DEFAULTS[key]

The environment cast is inferred from the *type of the default*, so every default must be
correctly typed (use "" / 0 / False, never None).
"""

from typing import Any

import environ
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.dispatch import receiver
from rest_framework.settings import perform_import

from vg_care_sso.apps import PLUGIN_NAME

env = environ.Env()


class PluginSettings:  # pragma: no cover
    """Access plugin settings as attributes.

    >>> from vg_care_sso.settings import plugin_settings
    >>> plugin_settings.SSO_ENABLED
    """

    def __init__(
        self,
        plugin_name: str = None,
        defaults: dict | None = None,
        import_strings: set | None = None,
        required_settings: set | None = None,
    ) -> None:
        if not plugin_name:
            raise ValueError("Plugin name must be provided")
        self.plugin_name = plugin_name
        self.defaults = defaults or {}
        self.import_strings = import_strings or set()
        self.required_settings = required_settings or set()
        self._cached_attrs = set()
        self.validate()

    def __getattr__(self, attr) -> Any:
        if attr not in self.defaults:
            raise AttributeError("Invalid setting: '%s'" % attr)

        val = self.defaults[attr]
        try:
            val = self.user_settings[attr]
        except KeyError:
            try:
                val = env(attr, cast=type(val))
            except environ.ImproperlyConfigured:
                pass

        if attr in self.import_strings:
            val = perform_import(val, attr)

        self._cached_attrs.add(attr)
        setattr(self, attr, val)
        return val

    @property
    def user_settings(self) -> dict:
        if not hasattr(self, "_user_settings"):
            self._user_settings = getattr(settings, "PLUGIN_CONFIGS", {}).get(
                self.plugin_name, {}
            )
        return self._user_settings

    def validate(self) -> None:
        for setting in self.required_settings:
            if not getattr(self, setting):
                raise ImproperlyConfigured(
                    f'The "{setting}" setting is required. '
                    f"Set it in the environment or in the {PLUGIN_NAME} plugin config."
                )

    def reload(self) -> None:
        for attr in self._cached_attrs:
            delattr(self, attr)
        self._cached_attrs.clear()
        if hasattr(self, "_user_settings"):
            delattr(self, "_user_settings")


# Credentials without which the plugin cannot function. A misconfigured deploy fails at boot.
REQUIRED_SETTINGS: set[str] = set()

DEFAULTS = {
    "SSO_ENABLED": True,
    # Public issuer URL, exactly as it appears in the tokens' `iss` claim.
    "SSO_ISSUER": "",
    # Where the backend fetches signing keys. Defaults to the issuer's Keycloak certs
    # endpoint; set it when the backend reaches Keycloak by another host name.
    "SSO_JWKS_URL": "",
    # The public (PKCE) browser client registered in Keycloak for CARE.
    "SSO_CLIENT_ID": "",
    "SSO_SCOPE": "openid profile email",
    "SSO_LABEL": "Sign in with SSO",
    # Create a CARE user on first sign-in. Off: only already-linked users may sign in.
    "SSO_CREATE_USERS": True,
    # Link a first-time SSO identity to an existing CARE user with the same username.
    # Off by default: a matching username alone would hand that account to the SSO user.
    # Turn on only for a one-off migration of existing accounts. Never links superusers.
    "SSO_LINK_EXISTING_USERS": False,
    # Sync department memberships from `group_details[].attrs.dept_id` to facility
    # organisations whose `metadata.hmis_dept_id` matches.
    "SSO_DEPARTMENT_SYNC": True,
    # JSON object: client role (resource_access.<client>.roles) -> CARE role name.
    # Earlier entries win when a user holds several.
    "SSO_ROLE_MAP": '{"doctor": "Doctor", "nurse": "Nurse", "staff": "Staff"}',
    # CARE role used for department membership when no client role maps. "" = no membership.
    "SSO_DEFAULT_ROLE": "",
    # JSON object: CARE role -> {`designation` claim -> CARE role that replaces it}. For
    # example {"Doctor": {"Professor": "Faculty"}}: a doctor whose designation is Professor
    # gets the Faculty role (a Doctor who also publishes their departments' forms). The claim
    # comes from vg_sso's `detail-profile` scope: add that scope to SSO_SCOPE.
    "SSO_DESIGNATION_ROLE_MAP": "{}",
    # Seconds of clock skew allowed when checking token times.
    "SSO_LEEWAY": 30,
}

plugin_settings = PluginSettings(
    PLUGIN_NAME, defaults=DEFAULTS, required_settings=REQUIRED_SETTINGS
)


@receiver(setting_changed)
def reload_plugin_settings(*args, **kwargs) -> None:
    if kwargs["setting"] == "PLUGIN_CONFIGS":
        plugin_settings.reload()
