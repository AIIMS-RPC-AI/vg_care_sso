from django.conf import settings
from django.db import models


class SSOIdentity(models.Model):
    """Links an identity at the SSO provider (issuer + subject) to a CARE user.

    `managed_memberships` holds the ids of the FacilityOrganizationUser rows this plugin
    created, so a later sync removes only those and never touches memberships an admin
    added by hand.
    """

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="sso_identity"
    )
    issuer = models.CharField(max_length=512)
    subject = models.CharField(max_length=255)
    managed_memberships = models.JSONField(default=list)
    last_claims = models.JSONField(default=dict)
    created_date = models.DateTimeField(auto_now_add=True)
    modified_date = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["issuer", "subject"], name="vg_care_sso_unique_issuer_subject"
            )
        ]

    def __str__(self):
        return f"{self.subject} @ {self.issuer}"
