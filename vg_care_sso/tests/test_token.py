"""SSO token exchange: verification, provisioning and department sync.

Run inside the backend container:
    python manage.py test vg_care_sso.tests --keepdb
"""

import time
import uuid
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse

from care.emr.models.organization import FacilityOrganizationUser
from care.security.models import RoleModel
from care.users.models import User
from care.utils.tests.base import CareAPITestBase
from vg_care_sso.models import SSOIdentity

ISSUER = "http://sso.test/realms/test"
CLIENT = "care-test"
CONFIG = {
    "vg_care_sso": {
        "SSO_ISSUER": ISSUER,
        "SSO_CLIENT_ID": CLIENT,
        "SSO_ROLE_MAP": '{"doctor": "SSO Doctor", "nurse": "SSO Nurse"}',
        "SSO_LINK_EXISTING_USERS": True,  # so the superuser guard itself is tested
    }
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign(claims, key=KEY):
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


@override_settings(PLUGIN_CONFIGS=CONFIG)
class SSOTokenTests(CareAPITestBase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.url = reverse("vg_care_sso-token")
        self.facility = self.create_facility(user=self.create_super_user())
        self.dept = self.create_facility_organization(
            facility=self.facility, org_type="dept", metadata={"hmis_dept_id": "14"}
        )
        self.other_dept = self.create_facility_organization(
            facility=self.facility, org_type="dept", metadata={"hmis_dept_id": "9"}
        )
        self.doctor = RoleModel.objects.create(name="SSO Doctor")
        self.nurse = RoleModel.objects.create(name="SSO Nurse")
        patcher = mock.patch(
            "vg_care_sso.utils.oidc.Verifier._key", return_value=KEY.public_key()
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def tokens(
        self, sub="u-1", username="dr_test", depts=("14",), roles=("doctor",), **over
    ):
        now = int(time.time())
        nonce = uuid.uuid4().hex
        base = {"iss": ISSUER, "sub": sub, "iat": now, "exp": now + 300}
        id_claims = {
            **base,
            "aud": CLIENT,
            "nonce": nonce,
            "jti": uuid.uuid4().hex,
            "preferred_username": username,
            "given_name": "Test",
            "family_name": "Doctor",
            "group_details": [
                {"path": f"/Departments/D{d}", "attrs": {"dept_id": [d]}} for d in depts
            ],
        }
        access_claims = {
            **base,
            "aud": "account",
            "azp": CLIENT,
            "resource_access": {CLIENT: {"roles": list(roles)}},
        }
        id_claims.update(over.pop("id", {}))
        access_claims.update(over.pop("access", {}))
        return {
            "id_token": sign(id_claims, over.get("key", KEY)),
            "access_token": sign(access_claims),
            "nonce": over.get("nonce", nonce),
        }

    def memberships(self, user):
        return set(
            FacilityOrganizationUser.objects.filter(user=user).values_list(
                "organization_id", "role_id"
            )
        )

    def test_first_sign_in_creates_user_and_syncs_department(self):
        r = self.client.post(self.url, self.tokens(), format="json")
        self.assertEqual(r.status_code, 200, r.content)
        self.assertIn("access", r.json())
        user = User.objects.get(username="dr_test")
        self.assertFalse(user.has_usable_password())
        self.assertEqual(self.memberships(user), {(self.dept.id, self.doctor.id)})

    def test_keeps_dotted_sso_username(self):
        r = self.client.post(
            self.url, self.tokens(username="Dr.Test.User"), format="json"
        )
        self.assertEqual(r.status_code, 200, r.content)
        self.assertTrue(User.objects.filter(username="dr.test.user").exists())

    def test_later_sign_in_follows_claims_and_keeps_manual_memberships(self):
        self.client.post(self.url, self.tokens(), format="json")
        user = User.objects.get(username="dr_test")
        manual = FacilityOrganizationUser.objects.create(
            organization=self.other_dept, user=user, role=self.nurse
        )
        # Moved out of dept 14, now a nurse: the managed membership goes, the manual stays.
        r = self.client.post(
            self.url, self.tokens(depts=(), roles=("nurse",)), format="json"
        )
        self.assertEqual(r.status_code, 200, r.content)
        self.assertEqual(
            self.memberships(user), {(manual.organization_id, self.nurse.id)}
        )

    def test_department_tree_from_vg_sso_mapper(self):
        tree = [
            {
                "name": "Departments",
                "grps": [{"name": "Cardiology", "attrs": {"dept_id": ["14"]}}],
            }
        ]
        r = self.client.post(
            self.url, self.tokens(depts=(), id={"group_details": tree}), format="json"
        )
        self.assertEqual(r.status_code, 200, r.content)
        user = User.objects.get(username="dr_test")
        self.assertEqual(self.memberships(user), {(self.dept.id, self.doctor.id)})

    @override_settings(
        PLUGIN_CONFIGS={
            "vg_care_sso": {
                **CONFIG["vg_care_sso"],
                "SSO_DESIGNATION_ROLE_MAP": '{"SSO Doctor": {"Professor": "SSO Faculty"}}',
            }
        }
    )
    def test_designation_swaps_the_role_for_mapped_roles_only(self):
        faculty = RoleModel.objects.create(name="SSO Faculty")
        r = self.client.post(
            self.url, self.tokens(id={"designation": "Professor"}), format="json"
        )
        self.assertEqual(r.status_code, 200, r.content)
        user = User.objects.get(username="dr_test")
        self.assertEqual(self.memberships(user), {(self.dept.id, faculty.id)})
        # Now a resident: the next sign-in brings back the Doctor role.
        self.client.post(
            self.url, self.tokens(id={"designation": "Senior Resident"}), format="json"
        )
        self.assertEqual(self.memberships(user), {(self.dept.id, self.doctor.id)})
        # A nurse who is a Professor (of nursing) keeps the Nurse role.
        self.client.post(
            self.url,
            self.tokens(roles=("nurse",), id={"designation": "Professor"}),
            format="json",
        )
        self.assertEqual(self.memberships(user), {(self.dept.id, self.nurse.id)})

    def test_rejects_bad_tokens(self):
        cases = {
            "wrong issuer": self.tokens(id={"iss": "http://evil.test"}),
            "wrong audience": self.tokens(id={"aud": "someone-else"}),
            "expired": self.tokens(id={"exp": int(time.time()) - 3600}),
            "nonce mismatch": self.tokens(nonce="x" * 32),
            "wrong signing key": self.tokens(key=OTHER_KEY),
            "access token for another client": self.tokens(access={"azp": "other"}),
            "access token for another user": self.tokens(access={"sub": "u-2"}),
        }
        for name, body in cases.items():
            with self.subTest(name):
                r = self.client.post(self.url, body, format="json")
                self.assertIn(r.status_code, (401, 403), r.content)
        self.assertFalse(User.objects.filter(username="dr_test").exists())

    def test_same_id_token_cannot_be_replayed(self):
        body = self.tokens()
        self.assertEqual(
            self.client.post(self.url, body, format="json").status_code, 200
        )
        self.assertIn(
            self.client.post(self.url, body, format="json").status_code, (401, 403)
        )

    @override_settings(
        PLUGIN_CONFIGS={
            "vg_care_sso": {**CONFIG["vg_care_sso"], "SSO_LINK_EXISTING_USERS": False}
        }
    )
    def test_does_not_take_over_a_same_username_account_by_default(self):
        existing = User.objects.create(username="dr_test", email="dr@x.test")
        r = self.client.post(self.url, self.tokens(), format="json")
        self.assertEqual(r.status_code, 403, r.content)
        self.assertFalse(SSOIdentity.objects.filter(user=existing).exists())

    def test_never_links_to_existing_superuser(self):
        User.objects.create_superuser(
            username="admin_sso", password="x", email="a@x.test"
        )
        r = self.client.post(self.url, self.tokens(username="admin_sso"), format="json")
        self.assertEqual(r.status_code, 403, r.content)
        self.assertFalse(SSOIdentity.objects.exists())

    def test_expired_sso_account_is_refused(self):
        body = self.tokens(id={"account_expiry": {"expired": True}})
        self.assertEqual(
            self.client.post(self.url, body, format="json").status_code, 403
        )
