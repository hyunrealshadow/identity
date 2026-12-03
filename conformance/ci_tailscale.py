"""Tailscale Funnel helpers for hosted OIDC conformance CI (stdlib-only)."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

TAILSCALE_API_BASE = "https://api.tailscale.com/api/v2"
SAFE_CERT_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.(crt|key)$")


def oauth_token_from_env() -> str:
    client_id = os.environ.get("TS_OAUTH_CLIENT_ID", "").strip()
    client_secret = os.environ.get("TS_OAUTH_SECRET", "").strip()
    if not client_id or not client_secret:
        raise RuntimeError(
            "TS_OAUTH_CLIENT_ID and TS_OAUTH_SECRET must both be set"
        )
    return fetch_oauth_token(client_id, client_secret)


def fetch_oauth_token(client_id: str, client_secret: str) -> str:
    credentials = base64.b64encode(
        f"{client_id}:{client_secret}".encode("utf-8")
    ).decode("ascii")
    body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode("utf-8")
    request = urllib.request.Request(
        f"{TAILSCALE_API_BASE}/oauth/token",
        data=body,
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"Tailscale OAuth token request failed ({error.code}): {detail}"
        ) from error
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Tailscale OAuth response did not include an access_token")
    return token


def _api_json(url: str, token: str, method: str = "GET") -> dict:
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}"},
        method=method,
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def stale_device_ids(devices: list[dict], hostname: str, tag: str) -> list[str]:
    matches: list[str] = []
    prefix = f"{hostname}-"
    for device in devices:
        device_id = device.get("id")
        device_hostname = device.get("hostname")
        tags = device.get("tags") or []
        if not isinstance(device_id, str) or not isinstance(device_hostname, str):
            continue
        if tag not in tags:
            continue
        if device_hostname == hostname or device_hostname.startswith(prefix):
            matches.append(device_id)
    return matches


def cleanup_stale_devices(hostname: str, tag: str) -> list[str]:
    token = oauth_token_from_env()
    payload = _api_json(f"{TAILSCALE_API_BASE}/tailnet/-/devices", token)
    devices = payload.get("devices") or []
    removed: list[str] = []
    for device_id in stale_device_ids(devices, hostname, tag):
        encoded_id = urllib.parse.quote(device_id, safe="")
        try:
            _api_json(
                f"{TAILSCALE_API_BASE}/device/{encoded_id}",
                token,
                method="DELETE",
            )
            removed.append(device_id)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                detail = error.read().decode("utf-8", errors="replace").strip()
                raise RuntimeError(
                    f"Failed to delete stale Tailscale device {device_id} ({error.code}): {detail}"
                ) from error
    return removed


def parse_public_url(status_json: str, expected_hostname: str | None = None) -> str | None:
    payload = json.loads(status_json)
    self_node = payload.get("Self") or {}
    dns_name = self_node.get("DNSName")
    if not isinstance(dns_name, str):
        return None
    fqdn = dns_name.strip().rstrip(".").lower()
    if not fqdn.endswith(".ts.net"):
        return None
    if expected_hostname:
        first_label = fqdn.split(".", 1)[0]
        if first_label != expected_hostname.lower():
            raise RuntimeError(
                f"Expected Tailscale hostname {expected_hostname!r}, got {fqdn!r}"
            )
    return f"https://{fqdn}"


def wait_for_public_url(
    expected_hostname: str | None = None,
    timeout: int = 60,
) -> str:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(
                ["tailscale", "status", "--json"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            url = parse_public_url(result.stdout, expected_hostname=expected_hostname)
            if url:
                return url
        except (subprocess.SubprocessError, ValueError) as error:
            last_error = error
        time.sleep(2)
    if last_error:
        raise RuntimeError(
            f"Tailscale did not publish a .ts.net DNSName within timeout: {last_error}"
        ) from last_error
    raise RuntimeError("Tailscale did not publish a .ts.net DNSName within timeout")


def _cache_passphrase() -> str:
    secret = (
        os.environ.get("TS_CERT_CACHE_KEY", "").strip()
        or os.environ.get("TS_OAUTH_SECRET", "").strip()
    )
    if not secret:
        raise RuntimeError(
            "TS_CERT_CACHE_KEY or TS_OAUTH_SECRET must be set to encrypt/decrypt certificates"
        )
    return hashlib.sha256(f"ts-cert-cache-v1:{secret}".encode("utf-8")).hexdigest()


def _validate_cert_member(member: tarfile.TarInfo) -> str:
    if not member.isfile():
        raise ValueError(f"Unexpected non-regular tar entry: {member.name!r}")
    if "/" in member.name or "\\" in member.name:
        raise ValueError(f"Unexpected nested path in cert archive: {member.name!r}")
    if not SAFE_CERT_FILENAME_RE.fullmatch(member.name):
        raise ValueError(f"Unexpected certificate filename: {member.name!r}")
    return member.name


def pack_certs(certs_dir: Path, output_file: Path) -> int:
    if not certs_dir.is_dir():
        raise RuntimeError(f"Certificate directory does not exist: {certs_dir}")
    cert_files = sorted(
        path
        for path in certs_dir.iterdir()
        if path.is_file() and SAFE_CERT_FILENAME_RE.fullmatch(path.name)
    )
    if not cert_files:
        raise RuntimeError(f"No .crt or .key files found in {certs_dir}")

    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w") as archive:
        for path in cert_files:
            archive.add(path, arcname=path.name, recursive=False)

    output_file.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TS_CERT_ENC_KEY"] = _cache_passphrase()
    subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "600000",
            "-salt",
            "-pass",
            "env:TS_CERT_ENC_KEY",
            "-out",
            str(output_file),
        ],
        input=archive_buffer.getvalue(),
        env=env,
        check=True,
        timeout=30,
    )
    return len(cert_files)


def restore_certs(input_file: Path, certs_dir: Path) -> int:
    if not input_file.is_file():
        raise RuntimeError(f"Encrypted certificate archive does not exist: {input_file}")

    env = os.environ.copy()
    env["TS_CERT_ENC_KEY"] = _cache_passphrase()
    decrypted = subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "600000",
            "-pass",
            "env:TS_CERT_ENC_KEY",
            "-in",
            str(input_file),
        ],
        capture_output=True,
        env=env,
        check=True,
        timeout=30,
    )

    certs_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(certs_dir, 0o700)

    count = 0
    with tarfile.open(fileobj=io.BytesIO(decrypted.stdout), mode="r:") as archive:
        for member in archive.getmembers():
            filename = _validate_cert_member(member)
            extracted = archive.extractfile(member)
            if extracted is None:
                raise ValueError(f"Unable to read tar member: {filename!r}")
            target = certs_dir / filename
            target.write_bytes(extracted.read())
            if os.name == "posix":
                os.chmod(target, 0o600)
            count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("validate-oauth", help="Verify Tailscale OAuth credentials")

    cleanup_parser = subparsers.add_parser(
        "cleanup-stale-devices",
        help="Delete leftover CI devices matching hostname and tag",
    )
    cleanup_parser.add_argument("--hostname", required=True)
    cleanup_parser.add_argument("--tag", required=True)

    public_url_parser = subparsers.add_parser(
        "public-url",
        help="Read the active node's https://*.ts.net URL from tailscale status",
    )
    public_url_parser.add_argument("--hostname", default=None)
    public_url_parser.add_argument("--timeout", type=int, default=60)

    pack_parser = subparsers.add_parser(
        "pack-certs",
        help="Encrypt cached Tailscale certificates for CI artifact/cache storage",
    )
    pack_parser.add_argument("--certs-dir", type=Path, required=True)
    pack_parser.add_argument("--output", type=Path, required=True)

    restore_parser = subparsers.add_parser(
        "restore-certs",
        help="Decrypt cached Tailscale certificates into Tailscale's state certs directory",
    )
    restore_parser.add_argument("--input", type=Path, required=True)
    restore_parser.add_argument("--certs-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "validate-oauth":
        oauth_token_from_env()
        print("Tailscale OAuth credentials are valid")
        return 0
    if args.command == "cleanup-stale-devices":
        removed = cleanup_stale_devices(args.hostname, args.tag)
        print(f"Removed {len(removed)} stale Tailscale device(s)")
        return 0
    if args.command == "public-url":
        print(wait_for_public_url(expected_hostname=args.hostname, timeout=args.timeout))
        return 0
    if args.command == "pack-certs":
        count = pack_certs(args.certs_dir, args.output)
        print(f"Encrypted {count} certificate file(s) to {args.output}")
        return 0
    if args.command == "restore-certs":
        count = restore_certs(args.input, args.certs_dir)
        print(f"Restored {count} certificate file(s) into {args.certs_dir}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
