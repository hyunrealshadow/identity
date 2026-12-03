import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ci_tailscale import (
    _validate_cert_member,
    oauth_token_from_env,
    pack_certs,
    parse_public_url,
    restore_certs,
    stale_device_ids,
)


class TailscaleCiHelperTests(unittest.TestCase):
    def test_parse_public_url_strips_trailing_dot_and_checks_hostname(self):
        status = json.dumps({"Self": {"DNSName": "identity-conformance.tailnet.ts.net."}})
        self.assertEqual(
            parse_public_url(status, expected_hostname="identity-conformance"),
            "https://identity-conformance.tailnet.ts.net",
        )

    def test_parse_public_url_rejects_non_ts_net_or_suffixed_hostname(self):
        non_ts = json.dumps({"Self": {"DNSName": "example.com."}})
        self.assertIsNone(parse_public_url(non_ts))

        suffixed = json.dumps({"Self": {"DNSName": "identity-conformance-1.tailnet.ts.net."}})
        with self.assertRaisesRegex(RuntimeError, "identity-conformance"):
            parse_public_url(suffixed, expected_hostname="identity-conformance")

    def test_stale_device_ids_filters_by_tag_and_hostname_prefix(self):
        devices = [
            {"id": "1", "hostname": "identity-conformance", "tags": ["tag:ci-conformance"]},
            {"id": "2", "hostname": "identity-conformance-1", "tags": ["tag:ci-conformance"]},
            {"id": "3", "hostname": "identity-conformance", "tags": ["tag:other"]},
            {"id": "4", "hostname": "prod-server", "tags": ["tag:ci-conformance"]},
            {"id": "5", "hostname": "identity-conformance-alt", "tags": []},
        ]
        self.assertEqual(
            stale_device_ids(devices, "identity-conformance", "tag:ci-conformance"),
            ["1", "2"],
        )

    def test_oauth_token_from_env_validates_presence_and_exchanges_token(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "TS_OAUTH_CLIENT_ID"):
                oauth_token_from_env()

        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"access_token": "ts-token-123"}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        with (
            patch.dict(
                os.environ,
                {"TS_OAUTH_CLIENT_ID": "client-1", "TS_OAUTH_SECRET": "secret-1"},
                clear=True,
            ),
            patch("ci_tailscale.urllib.request.urlopen", return_value=mock_resp) as urlopen,
        ):
            self.assertEqual(oauth_token_from_env(), "ts-token-123")
        urlopen.assert_called_once()

    def test_validate_cert_member_rejects_traversal_symlinks_and_unexpected_names(self):
        bad_path = tarfile.TarInfo("../evil.key")
        bad_path.type = tarfile.REGTYPE
        with self.assertRaises(ValueError):
            _validate_cert_member(bad_path)

        symlink = tarfile.TarInfo("node.ts.net.key")
        symlink.type = tarfile.SYMTYPE
        with self.assertRaises(ValueError):
            _validate_cert_member(symlink)

        bad_ext = tarfile.TarInfo("node.ts.net.pem")
        bad_ext.type = tarfile.REGTYPE
        with self.assertRaises(ValueError):
            _validate_cert_member(bad_ext)

        good = tarfile.TarInfo("identity-conformance.tailnet.ts.net.crt")
        good.type = tarfile.REGTYPE
        self.assertEqual(_validate_cert_member(good), "identity-conformance.tailnet.ts.net.crt")

    @unittest.skipUnless(shutil.which("openssl"), "openssl binary not available")
    def test_pack_and_restore_certs_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            dst_dir = root / "dst"
            archive = root / "certs.enc"
            src_dir.mkdir()
            (src_dir / "node.ts.net.crt").write_text("CERT-DATA", encoding="utf-8")
            (src_dir / "node.ts.net.key").write_text("KEY-DATA", encoding="utf-8")

            with patch.dict(os.environ, {"TS_OAUTH_SECRET": "test-oauth-secret"}, clear=False):
                packed = pack_certs(src_dir, archive)
                self.assertEqual(packed, 2)
                self.assertNotIn(b"KEY-DATA", archive.read_bytes())

                restored = restore_certs(archive, dst_dir)
                self.assertEqual(restored, 2)
                self.assertEqual((dst_dir / "node.ts.net.crt").read_text(encoding="utf-8"), "CERT-DATA")
                self.assertEqual((dst_dir / "node.ts.net.key").read_text(encoding="utf-8"), "KEY-DATA")
                if os.name == "posix":
                    self.assertEqual(os.stat(dst_dir).st_mode & 0o777, 0o700)
                    self.assertEqual(os.stat(dst_dir / "node.ts.net.key").st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
