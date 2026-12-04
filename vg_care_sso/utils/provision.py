"""Find or create the CARE user behind an SSO identity, and sync department memberships.

Department sync is ABAC from the token: every `group_details[].attrs.dept_id` the user
holds becomes a membership of each facility organisation whose `metadata.hmis_dept_id`
matches, with the CARE role mapped from the user's client roles. Only memberships this
plugin created are ever removed.
"""

from django.db import transaction
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied

from care.emr.models.organization import FacilityOrganization, FacilityOrganizationUser
from care.emr.resources.user.spec import is_valid_username
from care.security.models import RoleModel
from care.users.models import User
from vg_care_sso.models import SSOIdentity
from vg_care_sso.settings import plugin_settings
from vg_care_sso.utils.oidc import department_ids, designation_role, role_map


def care_role_for(
    client_roles: list[str], claims: dict | None = None
) -> RoleModel | None:
    held = set(client_roles)
    for client_role, care_role in role_map().items():
        if client_role in held:
            # A designation may swap the role, e.g. a Doctor who is a Professor -> Faculty.
            swapped = designation_role(care_role, claims or {})
            role = RoleModel.objects.filter(name=swapped or care_role).first()
            if role:
                return role
    if plugin_settings.SSO_DEFAULT_ROLE:
        return RoleModel.objects.filter(name=plugin_settings.SSO_DEFAULT_ROLE).first()
    return None


def _clean_username(raw: str) -> str:
    """The SSO username as-is (lower-cased), dots included, when CARE accepts it."""
    username = (raw or "").strip().lower()[:150]
    if not is_valid_username(username):
        raise AuthenticationFailed("The SSO account's username is not valid in CARE")
    return username


def _create_user(claims: dict, role: RoleModel | None) -> User:
    username = _clean_username(claims.get("preferred_username"))
    if User.objects.filter(username=username).exists():
        raise PermissionDenied(
            "A CARE account with this username exists but is not linked to SSO"
        )
    email = claims.get("email") or ""
    if email and User.objects.filter(email=email).exists():
        email = ""  # CARE keeps emails unique; don't fail sign-in over it
    user = User(
        username=username,
        first_name=(claims.get("given_name") or claims.get("name") or username)[:150],
        last_name=(claims.get("family_name") or "")[:150],
        email=email,
        user_type=role.name.lower() if role else None,
    )
    user.set_unusable_password()  # sign-in is through SSO only
    user.save()
    return user


def get_or_create_user(issuer: str, claims: dict, role: RoleModel | None) -> User:
    identity = (
        SSOIdentity.objects.select_related("user")
        .filter(issuer=issuer, subject=claims["sub"])
        .first()
    )
    if identity:
        user = identity.user
    else:
        username = _clean_username(claims.get("preferred_username"))
        user = User.objects.filter(username=username).first()
        if user and (
            not plugin_settings.SSO_LINK_EXISTING_USERS
            or user.is_superuser
            or SSOIdentity.objects.filter(user=user).exists()
        ):
            raise PermissionDenied(
                "A CARE account with this username exists but cannot be linked to SSO"
            )
        if not user and not plugin_settings.SSO_CREATE_USERS:
            raise PermissionDenied("No CARE account is linked to this SSO account")
        # One transaction, so a failure can't leave a user that SSO can never sign in.
        with transaction.atomic():
            if not user:
                user = _create_user(claims, role)
            identity = SSOIdentity.objects.create(
                user=user, issuer=issuer, subject=claims["sub"]
            )
    if not user.is_active or user.deleted:
        raise PermissionDenied("This CARE account is disabled")
    identity.last_claims = {
        k: claims.get(k)
        for k in ("preferred_username", "group_details", "employment_type")
    }
    identity.save(update_fields=["last_claims", "modified_date"])
    return user


def sync_departments(user: User, claims: dict, role: RoleModel | None) -> None:
    identity = user.sso_identity
    wanted = set()
    if role:
        dept_ids = department_ids(claims)
        orgs = FacilityOrganization.objects.filter(
            metadata__hmis_dept_id__in=list(dept_ids), deleted=False
        )
        wanted = {(org.id, role.id) for org in orgs}

    with transaction.atomic():
        managed = FacilityOrganizationUser.objects.filter(
            id__in=identity.managed_memberships, user=user
        )
        keep = []
        for membership in managed:
            key = (membership.organization_id, membership.role_id)
            if key in wanted:
                keep.append(membership.id)
                wanted.discard(key)
            else:
                membership.delete()
        existing = set(
            FacilityOrganizationUser.objects.filter(user=user).values_list(
                "organization_id", flat=True
            )
        )
        for org_id, role_id in wanted:
            if org_id in existing:
                continue  # an admin-made membership already covers this department
            org = FacilityOrganization.objects.get(id=org_id)
            membership = FacilityOrganizationUser.objects.create(
                organization=org, user=user, role_id=role_id
            )
            keep.append(membership.id)
        identity.managed_memberships = keep
        identity.save(update_fields=["managed_memberships", "modified_date"])
