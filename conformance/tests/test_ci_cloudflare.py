from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ci_cloudflare import (
    CloudflareConfigError,
    cleanup_stale_resources,
    destroy_ephemeral_tunnel,
    ensure_ephemeral_tunnel,
    generate_hostname,
    validate_config,
)


class _FakeResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class CloudflareCiHelperTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {
            "api_token": "cf-secret-token",
            "account_id": "acc-123",
            "zone_id": "zone-456",
            "domain": "example.com",
            "prefix": "identity-conformance",
        }

    def test_generate_hostname_is_unique_and_rejects_invalid_domains(self):
        with patch("ci_cloudflare.secrets.token_hex", side_effect=["aaaaaaaaaaaa", "bbbbbbbbbbbb"]):
            name1, host1 = generate_hostname("Example.COM.")
            name2, host2 = generate_hostname("example.com", prefix="ci")

        self.assertEqual(name1, "identity-conformance-aaaaaaaaaaaa")
        self.assertEqual(host1, "identity-conformance-aaaaaaaaaaaa.example.com")
        self.assertEqual(name2, "ci-bbbbbbbbbbbb")
        self.assertEqual(host2, "ci-bbbbbbbbbbbb.example.com")

        for bad in ("", "https://example.com", "example.com/path", "*.example.com", "localhost"):
            with self.subTest(bad=bad):
                with self.assertRaises(CloudflareConfigError):
                    generate_hostname(bad)

    def test_validate_config_checks_zone_ownership_and_tunnel_access(self):
        def fake_urlopen(req, timeout=30):
            if req.full_url.endswith("/zones/zone-456"):
                return _FakeResponse({"success": True, "result": {"name": "example.com"}})
            if "/accounts/acc-123/cfd_tunnel" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        with patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen):
            self.assertEqual(validate_config(self.cfg), "example.com")

        mismatched = {**self.cfg, "domain": "other.org"}
        with patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen):
            with self.assertRaises(CloudflareConfigError):
                validate_config(mismatched)

    def test_create_writes_non_secret_github_output(self):
        calls = []

        def fake_urlopen(req, timeout=30):
            body = json.loads(req.data.decode()) if req.data else None
            calls.append((req.get_method(), req.full_url, body))
            if req.get_method() == "GET" and "/cfd_tunnel?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/cfd_tunnel"):
                return _FakeResponse({"success": True, "result": {"id": "tun-1", "token": "secret-tun-token"}})
            if req.get_method() == "PUT" and req.full_url.endswith("/cfd_tunnel/tun-1/configurations"):
                return _FakeResponse({"success": True, "result": {}})
            if req.get_method() == "GET" and "/dns_records?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/zones/zone-456/dns_records"):
                return _FakeResponse({"success": True, "result": {"id": "rec-1"}})
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with tempfile.TemporaryDirectory() as tmp:
            output_path = Path(tmp) / "github.output"
            with (
                patch("ci_cloudflare.secrets.token_hex", return_value="0123456789ab"),
                patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen),
            ):
                metadata = ensure_ephemeral_tunnel(
                    self.cfg,
                    service_url="http://proxy:80",
                    github_output_path=output_path,
                )

            self.assertEqual(metadata["name"], "identity-conformance-0123456789ab")
            self.assertEqual(metadata["hostname"], "identity-conformance-0123456789ab.example.com")
            output_text = output_path.read_text(encoding="utf-8")
            self.assertIn("tunnel-name=identity-conformance-0123456789ab\n", output_text)
            self.assertIn("public-url=https://identity-conformance-0123456789ab.example.com\n", output_text)
            self.assertNotIn("secret-tun-token", output_text)

    def test_ensure_reuses_existing_run_tunnel_and_exports_github_env(self):
        calls = []

        def fake_urlopen(req, timeout=30):
            calls.append((req.get_method(), req.full_url))
            if req.get_method() == "GET" and "/cfd_tunnel?name=identity-conformance-0123456789ab" in req.full_url:
                return _FakeResponse({"success": True, "result": [{"id": "tun-1"}]})
            if req.get_method() == "DELETE" and req.full_url.endswith("/cfd_tunnel/tun-1/connections"):
                return _FakeResponse({"success": True, "result": None})
            if req.get_method() == "GET" and req.full_url.endswith("/cfd_tunnel/tun-1/token"):
                return _FakeResponse({"success": True, "result": "secret-tun-token"})
            if req.get_method() == "PUT" and req.full_url.endswith("/cfd_tunnel/tun-1/configurations"):
                return _FakeResponse({"success": True, "result": {}})
            if req.get_method() == "GET" and "/dns_records?" in req.full_url:
                return _FakeResponse({
                    "success": True,
                    "result": [{"id": "rec-1", "content": "tun-1.cfargotunnel.com", "proxied": True}],
                })
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / "github.env"
            url_file = root / "tunnel-url.txt"
            stdout = io.StringIO()
            with (
                patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen),
                patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False),
                patch("sys.stdout", stdout),
            ):
                metadata = ensure_ephemeral_tunnel(
                    self.cfg,
                    service_url="http://proxy:80",
                    name="identity-conformance-0123456789ab",
                    clear_connections=True,
                    github_env_path=env_path,
                    url_files=[url_file],
                )

            self.assertEqual(metadata["tunnel_id"], "tun-1")
            self.assertIn("::add-mask::secret-tun-token", stdout.getvalue())
            env_text = env_path.read_text(encoding="utf-8")
            self.assertIn("CF_TUNNEL_TOKEN=secret-tun-token\n", env_text)
            self.assertIn("IDENTITY_URL=https://identity-conformance-0123456789ab.example.com\n", env_text)
            self.assertIn("LOGIN_URL=https://identity-conformance-0123456789ab.example.com\n", env_text)
            self.assertEqual(url_file.read_text(encoding="utf-8"), "https://identity-conformance-0123456789ab.example.com\n")
            self.assertIn(("DELETE", "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/tun-1/connections"), calls)

    def test_ensure_recreates_tunnel_on_rerun_when_previously_destroyed(self):
        calls = []

        def fake_urlopen(req, timeout=30):
            calls.append((req.get_method(), req.full_url))
            if req.get_method() == "GET" and "/cfd_tunnel?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/cfd_tunnel"):
                return _FakeResponse({"success": True, "result": {"id": "tun-2", "token": "rerun-token"}})
            if req.get_method() == "PUT" and req.full_url.endswith("/cfd_tunnel/tun-2/configurations"):
                return _FakeResponse({"success": True, "result": {}})
            if req.get_method() == "GET" and "/dns_records?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/dns_records"):
                return _FakeResponse({"success": True, "result": {"id": "rec-2"}})
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen):
            metadata = ensure_ephemeral_tunnel(
                self.cfg,
                service_url="http://proxy:80",
                name="identity-conformance-0123456789ab",
            )

        self.assertEqual(metadata["tunnel_id"], "tun-2")
        self.assertEqual(metadata["hostname"], "identity-conformance-0123456789ab.example.com")

    def test_create_rolls_back_tunnel_if_dns_creation_fails(self):
        calls = []

        def fake_urlopen(req, timeout=30):
            calls.append((req.get_method(), req.full_url))
            if req.get_method() == "GET" and "/cfd_tunnel?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/cfd_tunnel"):
                return _FakeResponse({"success": True, "result": {"id": "tun-1", "token": "tok"}})
            if req.get_method() == "PUT":
                return _FakeResponse({"success": True, "result": {}})
            if req.get_method() == "GET" and "/dns_records?" in req.full_url:
                return _FakeResponse({"success": True, "result": []})
            if req.get_method() == "POST" and req.full_url.endswith("/dns_records"):
                raise urllib.error.HTTPError(req.full_url, 500, "boom", None, io.BytesIO(b"boom"))
            if req.get_method() == "DELETE":
                return _FakeResponse({"success": True, "result": None})
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with (
            patch("ci_cloudflare.secrets.token_hex", return_value="0123456789ab"),
            patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            with self.assertRaises(RuntimeError):
                ensure_ephemeral_tunnel(self.cfg, service_url="http://proxy:80")
        self.assertIn(("DELETE", "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/tun-1/connections"), calls)
        self.assertIn(("DELETE", "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/tun-1"), calls)

    def test_destroy_deletes_matching_dns_and_tunnel_and_rejects_non_ci_name(self):
        calls = []

        def fake_urlopen(req, timeout=30):
            calls.append((req.get_method(), req.full_url))
            if req.get_method() == "GET" and "/dns_records?" in req.full_url:
                return _FakeResponse({"success": True, "result": [{"id": "rec-1"}]})
            if req.get_method() == "GET" and "/cfd_tunnel?" in req.full_url:
                return _FakeResponse({"success": True, "result": [{"id": "tun-1"}]})
            if req.get_method() == "DELETE":
                return _FakeResponse({"success": True, "result": None})
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with self.assertRaises(CloudflareConfigError):
            destroy_ephemeral_tunnel(self.cfg, name="prod-tunnel")

        with patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen):
            tunnels, records = destroy_ephemeral_tunnel(self.cfg, name="identity-conformance-0123456789ab")

        self.assertEqual((tunnels, records), (1, 1))
        self.assertIn(("DELETE", "https://api.cloudflare.com/client/v4/zones/zone-456/dns_records/rec-1"), calls)
        self.assertIn(("DELETE", "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/tun-1"), calls)

    def test_cleanup_stale_only_removes_old_matching_ci_resources(self):
        deleted = []
        now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)

        def fake_urlopen(req, timeout=30):
            if req.get_method() == "GET" and "/cfd_tunnel" in req.full_url:
                return _FakeResponse({
                    "success": True,
                    "result": [
                        {"id": "stale-1", "name": "identity-conformance-aaaaaaaaaaaa", "created_at": "2026-12-04T00:00:00Z", "connections": []},
                        {"id": "fresh-1", "name": "identity-conformance-bbbbbbbbbbbb", "created_at": "2026-12-04T11:30:00Z", "connections": []},
                        {"id": "user-1", "name": "my-prod-tunnel", "created_at": "2025-01-01T00:00:00Z", "connections": []},
                    ],
                    "result_info": {"total_pages": 1},
                })
            if req.get_method() == "GET" and "/dns_records" in req.full_url:
                return _FakeResponse({
                    "success": True,
                    "result": [
                        {"id": "rec-stale", "name": "identity-conformance-aaaaaaaaaaaa.example.com", "content": "stale-1.cfargotunnel.com", "created_on": "2026-12-04T00:00:00Z"},
                        {"id": "rec-dangling", "name": "identity-conformance-cccccccccccc.example.com", "content": "gone-9.cfargotunnel.com", "created_on": "2026-12-04T00:00:00Z"},
                        {"id": "rec-fresh", "name": "identity-conformance-bbbbbbbbbbbb.example.com", "content": "fresh-1.cfargotunnel.com", "created_on": "2026-12-04T11:30:00Z"},
                        {"id": "rec-user", "name": "app.example.com", "content": "user-1.cfargotunnel.com", "created_on": "2025-01-01T00:00:00Z"},
                    ],
                    "result_info": {"total_pages": 1},
                })
            if req.get_method() == "DELETE":
                deleted.append(req.full_url)
                return _FakeResponse({"success": True, "result": None})
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with patch("ci_cloudflare.urllib.request.urlopen", side_effect=fake_urlopen):
            tunnels, records = cleanup_stale_resources(self.cfg, max_age_hours=6.0, now=now)

        self.assertEqual((tunnels, records), (1, 2))
        self.assertEqual(
            deleted,
            [
                "https://api.cloudflare.com/client/v4/zones/zone-456/dns_records/rec-stale",
                "https://api.cloudflare.com/client/v4/zones/zone-456/dns_records/rec-dangling",
                "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/stale-1/connections",
                "https://api.cloudflare.com/client/v4/accounts/acc-123/cfd_tunnel/stale-1",
            ],
        )


if __name__ == "__main__":
    unittest.main()
