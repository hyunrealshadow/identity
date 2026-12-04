import os
import time
from typing import Optional
from dataclasses import dataclass

from .client import ConformanceClient
from .browser_auth import BrowserAuthHandler


@dataclass
class TestResult:
    test_name: str
    status: str
    result: Optional[str]
    run_id: str


ROTATE_KEYS_TEST = "oidcc-server-rotate-keys"

SPECIAL_TIMEOUT_TESTS = {
    "oidcc-prompt-login": 120,
    "oidcc-max-age-1": 120,
    "oidcc-max-age-10000": 120,
    "oidcc-id-token-hint": 120,
    "oidcc-prompt-none-logged-in": 120,
    "oidcc-codereuse-30seconds": 90,
}

# Tests with longer idle wait tolerance (e.g. have forced delays)
SPECIAL_IDLE_TESTS = {
    "oidcc-refresh-token-rp-key-rotation": 35,
}

STOP_PLAN_STATUSES = {
    "INTERRUPTED",
    "TIMEOUT",
    "WAITING_AFTER_SCREENSHOT",
    "WAITING_NO_PROGRESS",
    "BROWSER_INTERACTION_FAILED",
    "MANUAL_REVIEW_REQUIRED",
}

TRANSIENT_TRANSPORT_ERROR_CLASSES = {
    "org.springframework.web.client.ResourceAccessException",
    "javax.net.ssl.SSLHandshakeException",
    "javax.net.ssl.SSLException",
    "java.net.SocketException",
    "java.net.SocketTimeoutException",
    "java.net.ConnectException",
    "java.net.UnknownHostException",
    "java.io.EOFException",
    "org.apache.hc.core5.http.NoHttpResponseException",
    "org.apache.hc.client5.http.HttpHostConnectException",
}

NON_TRANSIENT_TLS_MARKERS = ("pkix", "certificate", "certpath")
TRANSIENT_RETRY_DELAYS = (5, 10, 20, 30)


class TestRunner:
    def __init__(
        self,
        client: ConformanceClient,
        browser_auth: BrowserAuthHandler,
        timeout_per_test: int = 60,
        poll_interval: int = 2,
        internal_identity_url: str | None = None,
        max_transient_retries: int = 4,
    ):
        self.client = client
        self.browser_auth = browser_auth
        self.timeout_per_test = timeout_per_test
        self.poll_interval = poll_interval
        self.internal_identity_url = internal_identity_url or os.environ.get(
            "CONFORMANCE_INTERNAL_IDENTITY_URL"
        )
        self.max_transient_retries = max_transient_retries
        self.ui_review_required = False

    def _rotate_keys(self) -> bool:
        import urllib3
        urllib3.disable_warnings()
        try:
            import requests
            base_url = (
                self.internal_identity_url or self.browser_auth.identity_url
            ).rstrip("/")
            url = f"{base_url}/conformance/rotate-keys"
            resp = requests.post(url, verify=False, timeout=30)
            if resp.status_code == 200:
                print("    [rotate-keys] new key generated")
                return True
            print(f"    [rotate-keys] failed: {resp.status_code}")
            return False
        except Exception as exc:
            print(f"    [rotate-keys] error: {exc}")
            return False

    @staticmethod
    def _is_active_status(status: str) -> bool:
        return status in {"CREATED", "CONFIGURED", "RUNNING", "WAITING"}

    @staticmethod
    def _same_variant(left: dict, right: dict) -> bool:
        return left == right

    def _upload_screenshots(self, run_id: str, urls: list[str], method: str) -> bool:
        try:
            pending = self.client.get_pending_screenshots(run_id)
            if not pending:
                return False
            uploaded = False
            for entry in pending:
                upload_id = entry.get("upload")
                if not upload_id or entry.get("img"):
                    continue
                screenshot = self.browser_auth.screenshot_for_upload(urls, method, entry)
                if not screenshot:
                    self.ui_review_required = True
                    continue
                if self.client.upload_screenshot(run_id, upload_id, screenshot):
                    print(f"    Uploaded screenshot for {upload_id}")
                    uploaded = True
            return uploaded
        except Exception:
            return False

    def _transient_interruption_reason(self, run_id: str) -> str | None:
        get_logs = getattr(self.client, "get_test_logs", None)
        if not callable(get_logs):
            return None
        try:
            entries = get_logs(run_id) or []
        except Exception:
            return None

        for entry in reversed(entries):
            error_class = entry.get("error_class")
            cause_class = entry.get("cause_class")
            if (
                error_class not in TRANSIENT_TRANSPORT_ERROR_CLASSES
                and cause_class not in TRANSIENT_TRANSPORT_ERROR_CLASSES
            ):
                continue
            detail_parts = [
                str(entry.get(key) or "") for key in ("cause", "error", "msg")
            ]
            detail_lower = " ".join(detail_parts).lower()
            if any(marker in detail_lower for marker in NON_TRANSIENT_TLS_MARKERS):
                return None
            summary = next((part for part in detail_parts if part), "transport error")
            klass = cause_class or error_class or "TransportError"
            return f"{klass}: {summary}"

        return None

    def _wait_for_public_issuer(self, max_wait: int = 15) -> bool:
        identity_url = getattr(self.browser_auth, "identity_url", None)
        if not isinstance(identity_url, str) or not identity_url.strip():
            return True
        if "identity:5150" in identity_url or "localhost" in identity_url:
            return True
        try:
            import requests
        except ImportError:
            return True

        probe_url = identity_url.rstrip("/") + "/.well-known/openid-configuration"
        deadline = time.monotonic() + max_wait
        while True:
            try:
                resp = requests.get(probe_url, timeout=10)
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
            if time.monotonic() >= deadline:
                return False
            time.sleep(3)

    def _run_single_attempt(
        self, plan_id: str, test_name: str, variant: dict, run_id: str | None
    ) -> TestResult:
        self.browser_auth.reset_session()
        self.ui_review_required = False
        if run_id is None:
            run_id = self.client.start_test(plan_id, test_name, variant)

        # Handle OP key rotation: wait for CONFIGURED, rotate keys, then start
        if test_name == ROTATE_KEYS_TEST:
            for _ in range(30):
                info = self.client.get_test_info(run_id)
                if info.status == "CONFIGURED":
                    break
                time.sleep(self.poll_interval)
            if info.status == "CONFIGURED":
                self._rotate_keys()
                self.client.start_test_run(run_id)

        processed_urls = set()
        idle_cycles = 0

        timeout = SPECIAL_TIMEOUT_TESTS.get(test_name, self.timeout_per_test)
        max_idle = SPECIAL_IDLE_TESTS.get(test_name, 15)
        elapsed = 0
        while elapsed < timeout:
            time.sleep(self.poll_interval)
            elapsed += self.poll_interval

            info = self.client.get_test_info(run_id)

            if info.status == "FINISHED":
                return TestResult(test_name=test_name, status="FINISHED", result=info.result, run_id=run_id)

            if info.status == "INTERRUPTED":
                return TestResult(test_name=test_name, status="INTERRUPTED", result=None, run_id=run_id)

            if info.status == "WAITING":
                status_data = self.client.get_test_status(run_id)
                url_method = "GET"
                if status_data.get("browser") and status_data["browser"].get("urlsWithMethod"):
                    method_info = status_data["browser"]["urlsWithMethod"]
                    if isinstance(method_info, list):
                        for m in method_info:
                            if m.get("method"):
                                url_method = m["method"]
                                break
                    elif isinstance(method_info, dict) and method_info.get("method"):
                        url_method = method_info["method"]

                urls = self.client.get_browser_urls(run_id)
                has_new_urls = False
                for url in urls:
                    if url in processed_urls:
                        continue
                    processed_urls.add(url)
                    has_new_urls = True
                    success = self.browser_auth.handle_auth_url(url, url_method)
                    print(f"    [debug] handle_auth_url returned {success} for {url[:60]}...")
                    if not success:
                        return TestResult(
                            test_name=test_name,
                            status="BROWSER_INTERACTION_FAILED",
                            result=None,
                            run_id=run_id,
                        )
                    time.sleep(self.poll_interval)

                if has_new_urls:
                    idle_cycles = 0
                    continue

                if not has_new_urls:
                    uploaded = self._upload_screenshots(run_id, urls, url_method)
                    if self.ui_review_required:
                        print("    Required browser evidence was not observed in this interaction")
                        return TestResult(test_name, "MANUAL_REVIEW_REQUIRED", None, run_id)
                    if uploaded:
                        time.sleep(self.poll_interval)
                        info = self.client.get_test_info(run_id)
                        if info.status == "FINISHED":
                            return TestResult(
                                test_name=test_name,
                                status="FINISHED",
                                result=info.result,
                                run_id=run_id,
                            )
                        idle_cycles += 1
                        if idle_cycles >= 2:
                            return TestResult(
                                test_name=test_name,
                                status="WAITING_AFTER_SCREENSHOT",
                                result=None,
                                run_id=run_id,
                            )
                        continue

                    idle_cycles += 1
                    if idle_cycles >= max_idle:
                        return TestResult(
                            test_name=test_name,
                            status="WAITING_NO_PROGRESS",
                            result=None,
                            run_id=run_id,
                        )

        return TestResult(test_name=test_name, status="TIMEOUT", result=None, run_id=run_id)

    def run_single_test(self, plan_id: str, test_name: str, variant: dict) -> TestResult:
        modules = self.client.get_modules(plan_id)
        run_id = None

        for m in modules:
            if m.test_module == test_name and self._same_variant(m.variant, variant):
                if m.instances:
                    run_id = self.client.select_preferred_instance(m.instances)
                    info = self.client.get_test_info(run_id)
                    if info.status == "INTERRUPTED":
                        run_id = None
                    elif not self._is_active_status(info.status):
                        return TestResult(
                            test_name=test_name,
                            status=info.status,
                            result=info.result,
                            run_id=run_id,
                        )
                break

        for attempt in range(self.max_transient_retries + 1):
            result = self._run_single_attempt(plan_id, test_name, variant, run_id)
            if result.status == "INTERRUPTED" and attempt < self.max_transient_retries:
                reason = self._transient_interruption_reason(result.run_id)
                if reason is not None:
                    delay = TRANSIENT_RETRY_DELAYS[min(attempt, len(TRANSIENT_RETRY_DELAYS) - 1)]
                    print(
                        f"    [retry] transient transport error on {result.run_id} ({reason}); "
                        f"waiting {delay}s and retrying ({attempt + 1}/{self.max_transient_retries})..."
                    )
                    time.sleep(delay)
                    self._wait_for_public_issuer()
                    run_id = None
                    continue
            return result

        return result

    def run_all_tests(self, plan_id: str) -> list[TestResult]:
        modules = self.client.get_modules(plan_id)
        results = []
        total = len(modules)

        for i, m in enumerate(modules):
            print(f"[{i + 1}/{total}] {m.test_module}", end="", flush=True)

            if m.instances:
                run_id = self.client.select_preferred_instance(m.instances)
                info = self.client.get_test_info(run_id)
                result = info.result or "?"
                if info.status == "INTERRUPTED":
                    print(" - retrying interrupted instance")
                    result = self.run_single_test(plan_id, m.test_module, m.variant)
                    print(f" - {result.status} {result.result or ''}")
                    results.append(result)
                    if result.status in STOP_PLAN_STATUSES:
                        print(f"Stopping plan after {result.status} to avoid alias conflicts.")
                        break
                    continue
                if not self._is_active_status(info.status):
                    print(f" - already ran: {info.status} {result}")
                    results.append(
                        TestResult(
                            test_name=m.test_module,
                            status=info.status,
                            result=info.result,
                            run_id=run_id,
                        )
                    )
                    continue
                print(f" - resuming: {info.status} {result}")
                result = self.run_single_test(plan_id, m.test_module, m.variant)
                print(f" - {result.status} {result.result or ''}")
                results.append(result)
                if result.status in STOP_PLAN_STATUSES:
                    print(f"Stopping plan after {result.status} to avoid alias conflicts.")
                    break
                continue

            print(" ...", flush=True)
            result = self.run_single_test(plan_id, m.test_module, m.variant)
            print(f" - {result.status} {result.result or ''}")
            results.append(result)
            if result.status in STOP_PLAN_STATUSES:
                print(f"Stopping plan after {result.status} to avoid alias conflicts.")
                break

        return results

    def summarize_results(self, results: list[TestResult]) -> dict[str, int]:
        summary = {"PASSED": 0, "WARNING": 0, "REVIEW": 0, "SKIPPED": 0, "FAILED": 0, "MANUAL_REVIEW_REQUIRED": 0}
        for r in results:
            if r.status == "MANUAL_REVIEW_REQUIRED":
                summary["MANUAL_REVIEW_REQUIRED"] += 1
            elif r.status == "FINISHED" and r.result in summary:
                summary[r.result] += 1
            else:
                summary["FAILED"] += 1
        return summary

    def print_summary(self, results: list[TestResult]):
        summary = self.summarize_results(results)
        print("\n=== Results ===")
        for k, v in summary.items():
            print(f"{k}: {v}")

        failures = [
            r for r in results if r.result not in ("PASSED", "WARNING", "SKIPPED", "REVIEW")
        ]
        if failures:
            print("\n=== Failures ===")
            for f in failures:
                print(f"  {f.test_name}: {f.result or f.status} (ID: {f.run_id})")
