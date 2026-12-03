from django.apps import AppConfig

PLUGIN_NAME = "vg_care_sso"


class VgCareSsoConfig(AppConfig):
    name = PLUGIN_NAME
    verbose_name = "VG Care SSO"

    def ready(self):
        from vg_care_sso import signals  # noqa: F401
