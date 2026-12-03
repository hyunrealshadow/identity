import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import run
from plans import (
    PLANS,
    RESPONSE_TYPES,
    RESPONSE_TYPE_PROFILES,
    ci_cases,
    client_global_id,
    conformance_case_id,
    get_plan,
)
from scripts.runner import TestResult
DEFAULT_VARIANT = {
    "server_metadata": "discovery",
    "client_registration": "static_client",
}


class PlanVariantTests(unittest.TestCase):
    def test_hosted_plan_uses_unique_alias_without_mutating_defaults(self):
        with patch.dict(os.environ, {"CONFORMANCE_ALIAS": "identity-run-basic"}):
            plan = get_plan("basic", "https://example.trycloudflare.com")
        self.assertEqual(plan["alias"], "identity-run-basic")
        self.assertEqual(PLANS["basic"]["alias"], "identity")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://example.trycloudflare.com/.well-known/openid-configuration",
        )

    def test_config_profile_uses_no_variant_override(self):
        self.assertIsNone(run.plan_variant_for_profile("config"))

    def test_formpost_basic_profile_uses_default_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("formpost-basic"),
            DEFAULT_VARIANT,
        )

    def test_basic_profile_uses_default_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("basic"),
            DEFAULT_VARIANT,
        )

    def test_dynamic_certification_plan_uses_response_type_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("basic", "oidcc-dynamic-certification-test-plan"),
            {"response_type": "code"},
        )

    def test_dynamic_profile_uses_official_dynamic_plan_and_no_static_credentials(self):
        self.assertEqual(
            run.default_plan_name_for_profile("dynamic"),
            "oidcc-dynamic-certification-test-plan",
        )
        self.assertEqual(run.plan_variant_for_profile("dynamic"), {"response_type": "code"})
        self.assertNotIn("client", get_plan("dynamic"))

    def test_frontchannel_profile_uses_dedicated_client_and_logout_variant(self):
        self.assertEqual(
            run.default_plan_name_for_profile("frontchannel"),
            "oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
        )
        self.assertEqual(
            run.plan_variant_for_profile("frontchannel"),
            {"client_registration": "static_client", "response_type": "code"},
        )
        self.assertEqual(
            get_plan("frontchannel")["client"]["client_id"],
            client_global_id("00000011-0000-0000-0000-000000000001"),
        )
        self.assertNotEqual(
            get_plan("frontchannel")["client"]["client_id"],
            get_plan("backchannel")["client"]["client_id"],
        )

    def test_formpost_implicit_profile_uses_default_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("formpost-implicit"),
            DEFAULT_VARIANT,
        )

    def test_formpost_hybrid_profile_uses_default_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("formpost-hybrid"),
            DEFAULT_VARIANT,
        )

    def test_rp_init_logout_profile_uses_static_client_response_type_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("rp-init-logout"),
            {
                "client_registration": "static_client",
                "response_type": "code",
            },
        )

    def test_session_profile_uses_static_client_response_type_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("session"),
            {
                "client_registration": "static_client",
                "response_type": "code",
            },
        )

    def test_backchannel_profile_uses_static_client_response_type_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("backchannel"),
            {
                "client_registration": "static_client",
                "response_type": "code",
            },
        )

    def test_third_party_init_profile_uses_response_type_variant(self):
        self.assertEqual(
            run.plan_variant_for_profile("third-party-init"),
            {"response_type": "code"},
        )


class ProfileConfigurationTests(unittest.TestCase):
    def test_ci_expands_all_profiles_with_unique_report_case_ids(self):
        cases = ci_cases()
        self.assertTrue(cases)
        self.assertEqual(len({case['id'] for case in cases}), len(cases))
        expected = {
            (profile, response_type)
            for profile in PLANS
            for response_type in (RESPONSE_TYPES if profile in RESPONSE_TYPE_PROFILES else ("",))
        }
        self.assertEqual({(case['profile'], case['response_type']) for case in cases}, expected)
        for profile in RESPONSE_TYPE_PROFILES:
            selected = [case for case in cases if case['profile'] == profile]
            self.assertEqual([case['response_type'] for case in selected], list(RESPONSE_TYPES))
            for case in selected:
                self.assertEqual(case['id'], conformance_case_id(profile, case['response_type']))
                variant = run.plan_variant_for_profile(profile, response_type=case['response_type'])
                self.assertEqual(variant['response_type'], case['response_type'])
        self.assertEqual(len([case for case in cases if case['profile'] == 'basic']), 1)

    def test_every_ci_plan_has_a_supported_profile_and_official_plan_name(self):
        self.assertEqual(set(PLANS), set(run.SUPPORTED_PROFILES))
        self.assertEqual(set(PLANS), set(run.PLAN_NAMES))

    def test_new_formpost_profiles_are_supported(self):
        self.assertIn("formpost-implicit", run.SUPPORTED_PROFILES)
        self.assertIn("formpost-hybrid", run.SUPPORTED_PROFILES)

    def test_rp_init_logout_profile_is_supported(self):
        self.assertIn("rp-init-logout", run.SUPPORTED_PROFILES)

    def test_session_profile_is_supported(self):
        self.assertIn("session", run.SUPPORTED_PROFILES)

    def test_backchannel_profile_is_supported(self):
        self.assertIn("backchannel", run.SUPPORTED_PROFILES)

    def test_third_party_init_profile_is_supported(self):
        self.assertIn("third-party-init", run.SUPPORTED_PROFILES)

    def test_default_plan_name_for_new_formpost_profiles(self):
        self.assertEqual(
            run.default_plan_name_for_profile("formpost-implicit"),
            "oidcc-formpost-implicit-certification-test-plan",
        )
        self.assertEqual(
            run.default_plan_name_for_profile("formpost-hybrid"),
            "oidcc-formpost-hybrid-certification-test-plan",
        )

    def test_default_plan_name_for_rp_init_logout_profile(self):
        self.assertEqual(
            run.default_plan_name_for_profile("rp-init-logout"),
            "oidcc-rp-initiated-logout-certification-test-plan",
        )

    def test_default_plan_name_for_session_profile(self):
        self.assertEqual(
            run.default_plan_name_for_profile("session"),
            "oidcc-session-management-certification-test-plan",
        )

    def test_default_plan_name_for_backchannel_profile(self):
        self.assertEqual(
            run.default_plan_name_for_profile("backchannel"),
            "oidcc-backchannel-rp-initiated-logout-certification-test-plan",
        )

    def test_default_plan_name_for_third_party_init_profile(self):
        self.assertEqual(
            run.default_plan_name_for_profile("third-party-init"),
            "oidcc-3rdparty-init-login-certification-test-plan",
        )


class PlanFileTests(unittest.TestCase):
    def test_second_client_is_distinct_from_the_post_authentication_client(self):
        for profile, plan in PLANS.items():
            if "client2" in plan:
                with self.subTest(profile=profile):
                    self.assertNotEqual(plan["client2"]["client_id"], plan["client"]["client_id"])
                    self.assertNotEqual(plan["client2"]["client_id"], plan["client_secret_post"]["client_id"])


    def test_client_global_id_matches_identity_global_id_encoding(self):
        self.assertEqual(
            client_global_id("00000001-0000-0000-0000-000000000001"),
            "Q2xpZW50OgAAAAEAAAAAAAAAAAAAAAE",
        )

    def test_public_discovery_origin_does_not_change_default_plan(self):
        plan = get_plan("basic", "https://issuer.example.com/")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://issuer.example.com/.well-known/openid-configuration",
        )
        plan["client"]["client_id"] = "changed"
        original = get_plan("basic")
        self.assertEqual(original["server"]["discoveryUrl"], "https://identity:5150/.well-known/openid-configuration")
        self.assertEqual(original["client"]["client_id"], client_global_id("00000001-0000-0000-0000-000000000001"))

    def test_formpost_implicit_plan_exists_with_expected_defaults(self):
        plan = get_plan("formpost-implicit")

        self.assertEqual(plan["alias"], "identity-formpost-implicit")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000003-0000-0000-0000-000000000001"))

    def test_formpost_hybrid_plan_exists_with_expected_defaults(self):
        plan = get_plan("formpost-hybrid")

        self.assertEqual(plan["alias"], "identity-formpost-hybrid")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000005-0000-0000-0000-000000000001"))

    def test_rp_init_logout_plan_exists_with_expected_defaults(self):
        plan = get_plan("rp-init-logout")

        self.assertEqual(plan["alias"], "identity-rp-init-logout")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000012-0000-0000-0000-000000000001"))
        self.assertEqual(
            plan["client"]["client_secret"],
            "conformance-all-flows-secret-at-least-32-bytes",
        )

    def test_session_plan_exists_with_expected_defaults(self):
        plan = get_plan("session")

        self.assertEqual(plan["alias"], "identity-session")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000012-0000-0000-0000-000000000001"))
        self.assertEqual(
            plan["client"]["client_secret"],
            "conformance-all-flows-secret-at-least-32-bytes",
        )

    def test_backchannel_plan_exists_with_expected_defaults(self):
        plan = get_plan("backchannel")

        self.assertEqual(plan["alias"], "identity-backchannel")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000010-0000-0000-0000-000000000001"))
        self.assertEqual(
            plan["client"]["client_secret"],
            "conformance-backchannel-secret",
        )

    def test_third_party_init_plan_exists_with_expected_defaults(self):
        plan = get_plan("third-party-init")

        self.assertEqual(plan["alias"], "identity-3rdparty-init-login")
        self.assertEqual(
            plan["server"]["discoveryUrl"],
            "https://identity:5150/.well-known/openid-configuration",
        )
        self.assertEqual(plan["client"]["client_id"], client_global_id("00000012-0000-0000-0000-000000000001"))
        self.assertEqual(
            plan["client"]["client_secret"],
            "conformance-all-flows-secret-at-least-32-bytes",
        )


class ExitStatusTests(unittest.TestCase):
    def run_plan(self, results, module_count):
        client = MagicMock()
        client.create_plan_from_dict.return_value = "plan-1"
        client.get_modules.return_value = [MagicMock() for _ in range(module_count)]
        runner = MagicMock()
        runner.run_all_tests.return_value = results
        with (
            patch.object(sys, "argv", [
                "run.py", "--no-docker", "--exit-on-failure",
                "--identity-url", "https://issuer.example.com",
                "--discovery-origin", "https://issuer.example.com",
            ]),
            patch.object(run, "ConformanceClient", return_value=client),
            patch.object(run, "BrowserAuthHandler"),
            patch.object(run, "TestRunner", return_value=runner),
        ):
            result = run.main()
        self.assertEqual(
            client.create_plan_from_dict.call_args.args[0]["server"]["discoveryUrl"],
            "https://issuer.example.com/.well-known/openid-configuration",
        )
        return result

    def test_empty_plan_fails(self):
        self.assertEqual(self.run_plan([], 0), 1)

    def test_incomplete_plan_fails(self):
        self.assertEqual(self.run_plan([TestResult("one", "FINISHED", "PASSED", "1")], 2), 1)

    def test_unfinished_test_cannot_pass_with_review_result(self):
        self.assertEqual(self.run_plan([TestResult("one", "WAITING", "REVIEW", "1")], 1), 1)

    def test_completed_plan_passes(self):
        self.assertEqual(self.run_plan([TestResult("one", "FINISHED", "PASSED", "1")], 1), 0)


if __name__ == "__main__":
    unittest.main()
