import os
import sys
import unittest
from unittest.mock import patch


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.client import TestInfo, TestModule
from scripts.runner import TestResult, TestRunner


class TestRunnerSummaryTests(unittest.TestCase):
    def test_manual_ui_review_is_separate_from_passed_results(self):
        runner = TestRunner(None, None)
        result = TestResult("prompt-login", "MANUAL_REVIEW_REQUIRED", None, "1")
        self.assertEqual(runner.summarize_results([result])["MANUAL_REVIEW_REQUIRED"], 1)
        self.assertEqual(runner.summarize_results([result])["PASSED"], 0)
    def test_non_terminal_result_is_counted_as_failed(self):
        runner = TestRunner(None, None)
        results = [
            TestResult(
                test_name="oidcc-incomplete",
                status="WAITING_NO_PROGRESS",
                result=None,
                run_id="run-1",
            )
        ]

        self.assertEqual(runner.summarize_results(results)["FAILED"], 1)


class FakeClient:
    def __init__(self, modules, info_sequences, browser_urls=None, start_run_ids=None):
        self.modules = modules
        self.info_sequences = {run_id: list(sequence) for run_id, sequence in info_sequences.items()}
        self.browser_urls = browser_urls or {}
        self.start_run_ids = start_run_ids or {}
        self.started_tests = []
        self.events = []
        self.pending_screenshots = {}
        self.uploads = []

    def get_modules(self, _plan_id):
        return self.modules

    def select_preferred_instance(self, instances):
        if not instances:
            return None

        active_statuses = {"CREATED", "CONFIGURED", "RUNNING", "WAITING"}
        for instance_id in reversed(instances):
            info = self.info_sequences[instance_id][0]
            if info.status in active_statuses:
                return instance_id
        return instances[-1]

    def get_test_info(self, run_id):
        sequence = self.info_sequences[run_id]
        if len(sequence) > 1:
            return sequence.pop(0)
        return sequence[0]

    def get_test_status(self, run_id):
        urls = self.browser_urls.get(run_id, [])
        if not urls:
            return {"browser": {"urlsWithMethod": []}}

        return {
            "browser": {
                "urlsWithMethod": [{"url": urls[0], "method": "GET"}],
            }
        }

    def get_browser_urls(self, run_id):
        return self.browser_urls.get(run_id, [])

    def get_pending_screenshots(self, _run_id):
        return self.pending_screenshots.get(_run_id, [])

    def upload_screenshot(self, _run_id, _upload_id, _image_data):
        self.events.append(("upload", _upload_id, _image_data))
        self.uploads.append((_run_id, _upload_id, _image_data))
        return True

    def start_test(self, plan_id, test_name, variant):
        run_id = self.start_run_ids[test_name]
        self.started_tests.append((plan_id, test_name, variant, run_id))
        return run_id


class FakeBrowserAuth:
    def __init__(self):
        self.reset_calls = 0
        self.handled_urls = []
        self.events = []

    def reset_session(self):
        self.reset_calls += 1

    def handle_auth_url(self, auth_url, method="GET"):
        self.handled_urls.append((auth_url, method))
        self.events.append(("handle", auth_url, method))
        return True

    def screenshot_for_upload(self, urls, method="GET", requirement=None):
        self.events.append(("screenshot", tuple(urls), method))
        return "fresh-screenshot"


class TestRunnerResumeTests(unittest.TestCase):
    @patch("scripts.runner.time.sleep", return_value=None)
    def test_browser_failure_stops_without_retrying_or_starting_the_next_module(self, _sleep):
        client = FakeClient(
            modules=[TestModule("first", {}, ["run-1"], ""), TestModule("next", {}, [], "")],
            info_sequences={"run-1": [TestInfo("run-1", "WAITING", None)]},
            browser_urls={"run-1": ["https://issuer.example.com/oauth2/authorize"]},
        )
        browser = FakeBrowserAuth()
        with patch.object(browser, "handle_auth_url", return_value=False) as handle:
            runner = TestRunner(client, browser, poll_interval=1)
            results = runner.run_all_tests("plan-1")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, "BROWSER_INTERACTION_FAILED")
        self.assertEqual(runner.summarize_results(results)["FAILED"], 1)
        self.assertEqual(client.started_tests, [])
        handle.assert_called_once()

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_missing_ui_evidence_stops_plan_without_uploading_a_callback(self, _sleep):
        from scripts.browser_auth import BrowserAuthHandler

        client = FakeClient(
            modules=[
                TestModule("prompt-login", {}, ["review-run"], ""),
                TestModule("next-module", {}, [], ""),
            ],
            info_sequences={"review-run": [TestInfo("review-run", "WAITING", None)]},
        )
        client.pending_screenshots["review-run"] = [{"upload": "login-prompt"}]
        runner = TestRunner(client, BrowserAuthHandler("https://issuer.example.com"), poll_interval=1)
        results = runner.run_all_tests("plan-1")
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.status, "MANUAL_REVIEW_REQUIRED")
        self.assertIsNone(result.result)
        self.assertEqual(client.uploads, [])

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_all_tests_retries_interrupted_instance(self, _sleep):
        interrupted_run_id = "interrupted-run"
        retry_run_id = "retry-run"
        variant = {"response_type": "code"}
        client = FakeClient(
            modules=[TestModule("oidcc-retry", variant, [interrupted_run_id], "")],
            info_sequences={
                interrupted_run_id: [
                    TestInfo(interrupted_run_id, "INTERRUPTED", None)
                ],
                retry_run_id: [
                    TestInfo(retry_run_id, "WAITING", None),
                    TestInfo(retry_run_id, "FINISHED", "PASSED"),
                ],
            },
            start_run_ids={"oidcc-retry": retry_run_id},
        )
        runner = TestRunner(
            client, FakeBrowserAuth(), timeout_per_test=5, poll_interval=1
        )

        results = runner.run_all_tests("plan-1")

        self.assertEqual(results[0].status, "FINISHED")
        self.assertEqual(results[0].result, "PASSED")
        self.assertEqual(results[0].run_id, retry_run_id)
        self.assertEqual(
            client.started_tests,
            [("plan-1", "oidcc-retry", variant, retry_run_id)],
        )

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_single_test_resumes_waiting_instance(self, _sleep):
        run_id = "waiting-run"
        client = FakeClient(
            modules=[TestModule("oidcc-claims-locales", {}, [run_id], "")],
            info_sequences={
                run_id: [
                    TestInfo(run_id, "WAITING", None),
                    TestInfo(run_id, "WAITING", None),
                    TestInfo(run_id, "FINISHED", "PASSED"),
                ]
            },
            browser_urls={run_id: ["http://identity:5150/oauth2/authorize?claims_locales=se"]},
        )
        browser_auth = FakeBrowserAuth()
        runner = TestRunner(client, browser_auth, timeout_per_test=5, poll_interval=1)

        result = runner.run_single_test("plan-1", "oidcc-claims-locales", {})

        self.assertEqual(result.status, "FINISHED")
        self.assertEqual(result.result, "PASSED")
        self.assertEqual(result.run_id, run_id)
        self.assertEqual(client.started_tests, [])
        self.assertEqual(browser_auth.reset_calls, 1)
        self.assertEqual(
            browser_auth.handled_urls,
            [("http://identity:5150/oauth2/authorize?claims_locales=se", "GET")],
        )

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_all_tests_resumes_active_instance_before_starting_next_test(self, _sleep):
        waiting_run_id = "waiting-run"
        fresh_run_id = "fresh-run"
        client = FakeClient(
            modules=[
                TestModule("oidcc-claims-locales", {}, [waiting_run_id], ""),
                TestModule("oidcc-next", {"variant": "fresh"}, [], ""),
            ],
            info_sequences={
                waiting_run_id: [
                    TestInfo(waiting_run_id, "WAITING", None),
                    TestInfo(waiting_run_id, "WAITING", None),
                    TestInfo(waiting_run_id, "WAITING", None),
                    TestInfo(waiting_run_id, "FINISHED", "PASSED"),
                ],
                fresh_run_id: [
                    TestInfo(fresh_run_id, "WAITING", None),
                    TestInfo(fresh_run_id, "FINISHED", "PASSED"),
                ],
            },
            browser_urls={
                waiting_run_id: ["http://identity:5150/oauth2/authorize?claims_locales=se"],
                fresh_run_id: ["http://identity:5150/oauth2/authorize?client_id=fresh"],
            },
            start_run_ids={"oidcc-next": fresh_run_id},
        )
        browser_auth = FakeBrowserAuth()
        runner = TestRunner(client, browser_auth, timeout_per_test=5, poll_interval=1)

        results = runner.run_all_tests("plan-1")

        self.assertEqual([result.status for result in results], ["FINISHED", "FINISHED"])
        self.assertEqual([result.result for result in results], ["PASSED", "PASSED"])
        self.assertEqual([result.run_id for result in results], [waiting_run_id, fresh_run_id])
        self.assertEqual(client.started_tests, [("plan-1", "oidcc-next", {"variant": "fresh"}, fresh_run_id)])
        self.assertEqual(browser_auth.reset_calls, 2)
        self.assertEqual(
            browser_auth.handled_urls,
            [
                ("http://identity:5150/oauth2/authorize?claims_locales=se", "GET"),
                ("http://identity:5150/oauth2/authorize?client_id=fresh", "GET"),
            ],
        )

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_single_test_prefers_latest_active_instance(self, _sleep):
        interrupted_run_id = "interrupted-run"
        waiting_run_id = "waiting-run"
        client = FakeClient(
            modules=[
                TestModule("oidcc-claims-locales", {}, [interrupted_run_id, waiting_run_id], "")
            ],
            info_sequences={
                interrupted_run_id: [TestInfo(interrupted_run_id, "INTERRUPTED", None)],
                waiting_run_id: [
                    TestInfo(waiting_run_id, "WAITING", None),
                    TestInfo(waiting_run_id, "WAITING", None),
                    TestInfo(waiting_run_id, "FINISHED", "PASSED"),
                ],
            },
            browser_urls={waiting_run_id: ["http://identity:5150/oauth2/authorize?claims_locales=se"]},
        )
        browser_auth = FakeBrowserAuth()
        runner = TestRunner(client, browser_auth, timeout_per_test=5, poll_interval=1)

        result = runner.run_single_test("plan-1", "oidcc-claims-locales", {})

        self.assertEqual(result.status, "FINISHED")
        self.assertEqual(result.result, "PASSED")
        self.assertEqual(result.run_id, waiting_run_id)
        self.assertEqual(client.started_tests, [])
        self.assertEqual(
            browser_auth.handled_urls,
            [("http://identity:5150/oauth2/authorize?claims_locales=se", "GET")],
        )

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_single_test_does_not_resume_same_module_with_different_variant(self, _sleep):
        id_token_run_id = "id-token-run"
        hybrid_run_id = "hybrid-run"
        id_token_variant = {
            "client_auth_type": "client_secret_basic",
            "response_type": "id_token",
            "response_mode": "default",
        }
        hybrid_variant = {
            "client_auth_type": "client_secret_basic",
            "response_type": "id_token token",
            "response_mode": "default",
        }
        client = FakeClient(
            modules=[
                TestModule("oidcc-server", id_token_variant, [id_token_run_id], ""),
                TestModule("oidcc-server", hybrid_variant, [], ""),
            ],
            info_sequences={
                id_token_run_id: [TestInfo(id_token_run_id, "FINISHED", "PASSED")],
                hybrid_run_id: [
                    TestInfo(hybrid_run_id, "WAITING", None),
                    TestInfo(hybrid_run_id, "FINISHED", "PASSED"),
                ],
            },
            browser_urls={hybrid_run_id: ["http://identity:5150/oauth2/authorize?response_type=id_token+token"]},
            start_run_ids={"oidcc-server": hybrid_run_id},
        )
        browser_auth = FakeBrowserAuth()
        runner = TestRunner(client, browser_auth, timeout_per_test=5, poll_interval=1)

        result = runner.run_single_test("plan-1", "oidcc-server", hybrid_variant)

        self.assertEqual(result.status, "FINISHED")
        self.assertEqual(result.result, "PASSED")
        self.assertEqual(result.run_id, hybrid_run_id)
        self.assertEqual(client.started_tests, [("plan-1", "oidcc-server", hybrid_variant, hybrid_run_id)])
        self.assertEqual(
            browser_auth.handled_urls,
            [("http://identity:5150/oauth2/authorize?response_type=id_token+token", "GET")],
        )

    @patch("scripts.runner.time.sleep", return_value=None)
    def test_run_single_test_handles_new_browser_url_before_uploading_screenshot(self, _sleep):
        run_id = "review-run"
        logout_url = "http://identity:5150/openid/logout?id_token_hint=abc"
        client = FakeClient(
            modules=[TestModule("oidcc-review", {}, [run_id], "")],
            info_sequences={
                run_id: [
                    TestInfo(run_id, "WAITING", None),
                    TestInfo(run_id, "WAITING", None),
                    TestInfo(run_id, "WAITING", None),
                    TestInfo(run_id, "FINISHED", "REVIEW"),
                ]
            },
            browser_urls={run_id: [logout_url]},
        )
        client.pending_screenshots[run_id] = [{"upload": "shot-1"}]
        browser_auth = FakeBrowserAuth()
        runner = TestRunner(client, browser_auth, timeout_per_test=5, poll_interval=1)

        result = runner.run_single_test("plan-1", "oidcc-review", {})

        self.assertEqual(result.status, "FINISHED")
        self.assertEqual(result.result, "REVIEW")
        self.assertEqual(browser_auth.handled_urls, [(logout_url, "GET")])
        self.assertEqual(client.uploads, [(run_id, "shot-1", "fresh-screenshot")])

    def test_rotate_keys_prefers_internal_identity_url_when_configured(self):
        browser_auth = FakeBrowserAuth()
        browser_auth.identity_url = "https://public.ts.net"
        runner = TestRunner(
            None,
            browser_auth,
            internal_identity_url="https://identity:5150/",
        )
        with patch("requests.post") as post:
            post.return_value.status_code = 200
            self.assertTrue(runner._rotate_keys())
        post.assert_called_once_with(
            "https://identity:5150/conformance/rotate-keys",
            verify=False,
            timeout=30,
        )

    def test_rotate_keys_falls_back_to_public_identity_url(self):
        browser_auth = FakeBrowserAuth()
        browser_auth.identity_url = "https://public.ts.net/"
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CONFORMANCE_INTERNAL_IDENTITY_URL", None)
            runner = TestRunner(None, browser_auth)
        with patch("requests.post") as post:
            post.return_value.status_code = 200
            self.assertTrue(runner._rotate_keys())
        post.assert_called_once_with(
            "https://public.ts.net/conformance/rotate-keys",
            verify=False,
            timeout=30,
        )


if __name__ == "__main__":
    unittest.main()
