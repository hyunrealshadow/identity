"""Ephemeral Cloudflare Named Tunnel helpers for hosted OIDC conformance CI (stdlib-only)."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PREFIX_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,45}[a-z0-9])?$")
CNAME_TARGET_SUFFIX = ".cfargotunnel.com"


class CloudflareConfigError(RuntimeError):
    """Raised when required Cloudflare environment variables are missing or invalid."""


def normalize_domain(raw: str) -> str:
    domain = (raw or "").strip().strip(".").lower()
    if not domain or "://" in domain or "/" in domain or "*" in domain:
        raise CloudflareConfigError(f"Invalid CF_DOMAIN: {raw!r}")
    labels = domain.split(".")
    if len(labels) < 2 or not all(DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise CloudflareConfigError(f"Invalid CF_DOMAIN: {raw!r}")
    return domain


def normalize_prefix(raw: str | None) -> str:
    prefix = (raw or "identity-conformance").strip().strip("-").lower()
    if not prefix or not PREFIX_RE.fullmatch(prefix):
        raise CloudflareConfigError(f"Invalid CF_SUBDOMAIN_PREFIX: {raw!r}")
    return prefix


def ci_tunnel_name_pattern(prefix: str) -> re.Pattern[str]:
    clean_prefix = normalize_prefix(prefix)
    return re.compile(rf"^{re.escape(clean_prefix)}-[0-9a-f]{{12}}$")


def validate_tunnel_name(name: str, prefix: str) -> str:
    clean = (name or "").strip().lower()
    if not ci_tunnel_name_pattern(prefix).fullmatch(clean):
        raise CloudflareConfigError(
            f"Invalid CI tunnel name {name!r}; expected {prefix}-<12-hex>"
        )
    return clean


def generate_hostname(domain: str, prefix: str | None = None) -> tuple[str, str]:
    clean_domain = normalize_domain(domain)
    clean_prefix = normalize_prefix(prefix)
    name = f"{clean_prefix}-{secrets.token_hex(6)}"
    return name, f"{name}.{clean_domain}"


def config_from_env(env: dict[str, str] | None = None) -> dict[str, str]:
    source = os.environ if env is None else env
    api_token = source.get("CF_API_TOKEN", "").strip()
    account_id = source.get("CF_ACCOUNT_ID", "").strip()
    zone_id = source.get("CF_ZONE_ID", "").strip()
    domain = normalize_domain(source.get("CF_DOMAIN", ""))
    prefix = normalize_prefix(source.get("CF_SUBDOMAIN_PREFIX"))
    missing = [
        key
        for key, val in (
            ("CF_API_TOKEN", api_token),
            ("CF_ACCOUNT_ID", account_id),
            ("CF_ZONE_ID", zone_id),
        )
        if not val
    ]
    if missing:
        raise CloudflareConfigError(
            f"Missing required Cloudflare environment variable(s): {', '.join(missing)}"
        )
    return {
        "api_token": api_token,
        "account_id": account_id,
        "zone_id": zone_id,
        "domain": domain,
        "prefix": prefix,
    }


def _api_request(
    path: str,
    api_token: str,
    *,
    method: str = "GET",
    payload: dict | None = None,
    ignore_statuses: set[int] | None = None,
) -> dict:
    url = f"{CLOUDFLARE_API_BASE}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            body = json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        if ignore_statuses and error.code in ignore_statuses:
            return {"success": True, "result": None}
        detail = error.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"Cloudflare API {method} {path} failed ({error.code}): {detail}"
        ) from error
    if not body.get("success", True):
        raise RuntimeError(f"Cloudflare API {method} {path} returned errors: {body.get('errors')}")
    return body


def validate_config(cfg: dict[str, str]) -> str:
    zone = _api_request(f"/zones/{urllib.parse.quote(cfg['zone_id'], safe='')}", cfg["api_token"])
    zone_name = ((zone.get("result") or {}).get("name") or "").strip().rstrip(".").lower()
    if not zone_name:
        raise RuntimeError("Cloudflare zone response did not include a zone name")
    domain = cfg["domain"]
    if domain != zone_name and not domain.endswith("." + zone_name):
        raise CloudflareConfigError(
            f"CF_DOMAIN {domain!r} does not belong to Cloudflare zone {zone_name!r}"
        )
    _api_request(
        f"/accounts/{urllib.parse.quote(cfg['account_id'], safe='')}/cfd_tunnel?per_page=1&is_deleted=false",
        cfg["api_token"],
    )
    return zone_name


def _delete_dns_record(cfg: dict[str, str], record_id: str) -> None:
    _api_request(
        f"/zones/{urllib.parse.quote(cfg['zone_id'], safe='')}/dns_records/{urllib.parse.quote(record_id, safe='')}",
        cfg["api_token"],
        method="DELETE",
        ignore_statuses={404},
    )


def _clear_tunnel_connections(cfg: dict[str, str], tunnel_id: str) -> None:
    account = urllib.parse.quote(cfg["account_id"], safe="")
    tid = urllib.parse.quote(tunnel_id, safe="")
    _api_request(
        f"/accounts/{account}/cfd_tunnel/{tid}/connections",
        cfg["api_token"],
        method="DELETE",
        ignore_statuses={404},
    )


def _delete_tunnel(cfg: dict[str, str], tunnel_id: str) -> None:
    account = urllib.parse.quote(cfg["account_id"], safe="")
    tid = urllib.parse.quote(tunnel_id, safe="")
    _clear_tunnel_connections(cfg, tunnel_id)
    try:
        _api_request(
            f"/accounts/{account}/cfd_tunnel/{tid}",
            cfg["api_token"],
            method="DELETE",
            ignore_statuses={404},
        )
    except RuntimeError as error:
        if "(400)" not in str(error):
            raise
        time.sleep(2)
        _clear_tunnel_connections(cfg, tunnel_id)
        _api_request(
            f"/accounts/{account}/cfd_tunnel/{tid}",
            cfg["api_token"],
            method="DELETE",
            ignore_statuses={404},
        )


def _upsert_proxied_cname(cfg: dict[str, str], hostname: str, tunnel_id: str) -> tuple[str, bool]:
    zone = urllib.parse.quote(cfg["zone_id"], safe="")
    target = f"{tunnel_id}{CNAME_TARGET_SUFFIX}"
    existing = _api_request(
        f"/zones/{zone}/dns_records?type=CNAME&name={urllib.parse.quote(hostname, safe='')}",
        cfg["api_token"],
    ).get("result") or []
    body = {
        "type": "CNAME",
        "name": hostname,
        "content": target,
        "proxied": True,
        "ttl": 1,
        "comment": "Ephemeral OIDC conformance CI tunnel",
    }
    if existing:
        record = existing[0]
        record_id = record.get("id")
        if not isinstance(record_id, str) or not record_id:
            raise RuntimeError("Cloudflare DNS record listing returned a record without an id")
        for extra in existing[1:]:
            extra_id = extra.get("id")
            if isinstance(extra_id, str) and extra_id:
                _delete_dns_record(cfg, extra_id)
        if (record.get("content") or "").lower() != target.lower() or not record.get("proxied"):
            _api_request(
                f"/zones/{zone}/dns_records/{urllib.parse.quote(record_id, safe='')}",
                cfg["api_token"],
                method="PUT",
                payload=body,
            )
        return record_id, False

    created = _api_request(
        f"/zones/{zone}/dns_records",
        cfg["api_token"],
        method="POST",
        payload=body,
    )
    record_id = (created.get("result") or {}).get("id")
    if not isinstance(record_id, str) or not record_id:
        raise RuntimeError("Cloudflare DNS record creation did not return a record id")
    return record_id, True


def ensure_ephemeral_tunnel(
    cfg: dict[str, str],
    *,
    service_url: str,
    name: str | None = None,
    clear_connections: bool = False,
    github_output_path: Path | None = None,
    github_env_path: Path | None = None,
    url_files: list[Path] | None = None,
) -> dict[str, str]:
    account = urllib.parse.quote(cfg["account_id"], safe="")
    if name is None:
        tunnel_name, hostname = generate_hostname(cfg["domain"], cfg["prefix"])
    else:
        tunnel_name = validate_tunnel_name(name, cfg["prefix"])
        hostname = f"{tunnel_name}.{cfg['domain']}"

    created_new_tunnel = False
    created_new_record = False
    tunnel_id: str | None = None
    record_id: str | None = None

    try:
        existing_tunnels = _api_request(
            f"/accounts/{account}/cfd_tunnel?name={urllib.parse.quote(tunnel_name, safe='')}&is_deleted=false",
            cfg["api_token"],
        ).get("result") or []

        if existing_tunnels:
            tunnel_id = existing_tunnels[0].get("id")
            if not isinstance(tunnel_id, str) or not tunnel_id:
                raise RuntimeError("Cloudflare tunnel lookup did not return a tunnel id")
            if clear_connections:
                _clear_tunnel_connections(cfg, tunnel_id)
            token = _api_request(
                f"/accounts/{account}/cfd_tunnel/{urllib.parse.quote(tunnel_id, safe='')}/token",
                cfg["api_token"],
            ).get("result")
        else:
            created_new_tunnel = True
            created = _api_request(
                f"/accounts/{account}/cfd_tunnel",
                cfg["api_token"],
                method="POST",
                payload={"name": tunnel_name, "config_src": "cloudflare"},
            )
            result = created.get("result") or {}
            tunnel_id = result.get("id")
            if not isinstance(tunnel_id, str) or not tunnel_id:
                raise RuntimeError("Cloudflare tunnel creation did not return a tunnel id")
            token = result.get("token")
            if not isinstance(token, str) or not token:
                token = _api_request(
                    f"/accounts/{account}/cfd_tunnel/{urllib.parse.quote(tunnel_id, safe='')}/token",
                    cfg["api_token"],
                ).get("result")

        if not isinstance(token, str) or not token:
            raise RuntimeError("Cloudflare tunnel did not provide a tunnel token")

        _api_request(
            f"/accounts/{account}/cfd_tunnel/{urllib.parse.quote(tunnel_id, safe='')}/configurations",
            cfg["api_token"],
            method="PUT",
            payload={
                "config": {
                    "ingress": [
                        {"hostname": hostname, "service": service_url},
                        {"service": "http_status:404"},
                    ]
                }
            },
        )
        record_id, created_new_record = _upsert_proxied_cname(cfg, hostname, tunnel_id)
    except Exception:
        if created_new_record and record_id:
            try:
                _delete_dns_record(cfg, record_id)
            except Exception:
                pass
        if created_new_tunnel and tunnel_id:
            try:
                _delete_tunnel(cfg, tunnel_id)
            except Exception:
                pass
        raise

    public_url = f"https://{hostname}"
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{token}", flush=True)

    if github_output_path is not None:
        with github_output_path.open("a", encoding="utf-8") as handle:
            handle.write(f"tunnel-name={tunnel_name}\n")
            handle.write(f"public-url={public_url}\n")

    if github_env_path is not None:
        with github_env_path.open("a", encoding="utf-8") as handle:
            handle.write(f"CF_TUNNEL_TOKEN={token}\n")
            handle.write(f"IDENTITY_URL={public_url}\n")
            handle.write(f"LOGIN_URL={public_url}\n")

    for url_file in url_files or []:
        url_file.parent.mkdir(parents=True, exist_ok=True)
        url_file.write_text(public_url + "\n", encoding="utf-8")

    return {
        "tunnel_id": tunnel_id,
        "record_id": record_id,
        "hostname": hostname,
        "name": tunnel_name,
    }


def destroy_ephemeral_tunnel(cfg: dict[str, str], *, name: str) -> tuple[int, int]:
    tunnel_name = validate_tunnel_name(name, cfg["prefix"])
    hostname = f"{tunnel_name}.{cfg['domain']}"
    account = urllib.parse.quote(cfg["account_id"], safe="")
    zone = urllib.parse.quote(cfg["zone_id"], safe="")

    records = _api_request(
        f"/zones/{zone}/dns_records?type=CNAME&name={urllib.parse.quote(hostname, safe='')}",
        cfg["api_token"],
    ).get("result") or []
    deleted_records = 0
    for record in records:
        record_id = record.get("id")
        if isinstance(record_id, str) and record_id:
            _delete_dns_record(cfg, record_id)
            deleted_records += 1

    tunnels = _api_request(
        f"/accounts/{account}/cfd_tunnel?name={urllib.parse.quote(tunnel_name, safe='')}&is_deleted=false",
        cfg["api_token"],
    ).get("result") or []
    deleted_tunnels = 0
    for tunnel in tunnels:
        tunnel_id = tunnel.get("id")
        if isinstance(tunnel_id, str) and tunnel_id:
            _delete_tunnel(cfg, tunnel_id)
            deleted_tunnels += 1

    return deleted_tunnels, deleted_records


def _parse_iso_timestamp(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _list_paginated(path: str, api_token: str) -> list[dict]:
    items: list[dict] = []
    page = 1
    separator = "&" if "?" in path else "?"
    while True:
        resp = _api_request(f"{path}{separator}page={page}&per_page=100", api_token)
        batch = resp.get("result") or []
        items.extend(batch)
        info = resp.get("result_info") or {}
        total_pages = info.get("total_pages") or 1
        if page >= total_pages or not batch:
            break
        page += 1
    return items


def cleanup_stale_resources(
    cfg: dict[str, str],
    *,
    max_age_hours: float = 6.0,
    now: datetime | None = None,
) -> tuple[int, int]:
    current = now or datetime.now(timezone.utc)
    cutoff = current - timedelta(hours=max_age_hours)
    pattern = ci_tunnel_name_pattern(cfg["prefix"])
    account = urllib.parse.quote(cfg["account_id"], safe="")
    zone = urllib.parse.quote(cfg["zone_id"], safe="")

    tunnels = _list_paginated(f"/accounts/{account}/cfd_tunnel?is_deleted=false", cfg["api_token"])
    records = _list_paginated(f"/zones/{zone}/dns_records?type=CNAME", cfg["api_token"])

    active_tunnel_ids: set[str] = set()
    stale_tunnel_ids: set[str] = set()
    for tunnel in tunnels:
        tid = tunnel.get("id")
        if isinstance(tid, str):
            active_tunnel_ids.add(tid)
        tname = tunnel.get("name") or ""
        if not pattern.fullmatch(tname):
            continue
        if tunnel.get("connections"):
            continue
        created_at = _parse_iso_timestamp(tunnel.get("created_at"))
        if created_at is not None and created_at <= cutoff and isinstance(tid, str):
            stale_tunnel_ids.add(tid)

    deleted_records = 0
    for record in records:
        rid = record.get("id")
        rname = (record.get("name") or "").lower()
        content = (record.get("content") or "").lower()
        if not isinstance(rid, str) or not content.endswith(CNAME_TARGET_SUFFIX):
            continue
        first_label = rname.split(".", 1)[0]
        if not pattern.fullmatch(first_label):
            continue
        target_tunnel_id = content[: -len(CNAME_TARGET_SUFFIX)]
        created_on = _parse_iso_timestamp(record.get("created_on"))
        is_stale_tunnel = target_tunnel_id in stale_tunnel_ids
        is_dangling_old = (
            target_tunnel_id not in active_tunnel_ids
            and created_on is not None
            and created_on <= cutoff
        )
        if is_stale_tunnel or is_dangling_old:
            _delete_dns_record(cfg, rid)
            deleted_records += 1

    deleted_tunnels = 0
    for tid in sorted(stale_tunnel_ids):
        _delete_tunnel(cfg, tid)
        deleted_tunnels += 1

    return deleted_tunnels, deleted_records


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("validate", help="Validate Cloudflare credentials and zone domain")

    create_parser = subparsers.add_parser("create", help="Create an ephemeral tunnel and DNS record")
    create_parser.add_argument("--service-url", required=True, help="Origin service URL (e.g. http://proxy:80)")
    create_parser.add_argument("--name", help="Optional pre-generated CI tunnel name")
    create_parser.add_argument("--github-output", type=Path, help="Optional GITHUB_OUTPUT file to append non-secret outputs")
    create_parser.add_argument("--github-env", type=Path, help="Optional GITHUB_ENV file to append exports")
    create_parser.add_argument("--url-file", type=Path, action="append", default=[], help="Write public URL to file")

    ensure_parser = subparsers.add_parser("ensure", help="Attach to or recreate the run's ephemeral tunnel")
    ensure_parser.add_argument("--name", required=True, help="CI tunnel name from prepare")
    ensure_parser.add_argument("--service-url", required=True, help="Origin service URL (e.g. http://proxy:80)")
    ensure_parser.add_argument("--clear-connections", action="store_true", help="Disconnect any stale cloudflared connectors")
    ensure_parser.add_argument("--github-env", type=Path, help="Optional GITHUB_ENV file to append exports")
    ensure_parser.add_argument("--url-file", type=Path, action="append", default=[], help="Write public URL to file")

    destroy_parser = subparsers.add_parser("destroy", help="Destroy an ephemeral tunnel and DNS record by name")
    destroy_parser.add_argument("--name", required=True, help="CI tunnel name to destroy")

    cleanup_parser = subparsers.add_parser("cleanup-stale", help="Remove stale CI tunnels and DNS records")
    cleanup_parser.add_argument("--max-age-hours", type=float, default=6.0)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = config_from_env()

    if args.command == "validate":
        zone_name = validate_config(cfg)
        print(f"Cloudflare credentials valid for {cfg['domain']} (zone: {zone_name})")
        return 0
    if args.command == "create":
        metadata = ensure_ephemeral_tunnel(
            cfg,
            service_url=args.service_url,
            name=args.name,
            github_output_path=args.github_output,
            github_env_path=args.github_env,
            url_files=args.url_file,
        )
        print(f"Created ephemeral Cloudflare tunnel {metadata['name']} -> https://{metadata['hostname']}")
        return 0
    if args.command == "ensure":
        metadata = ensure_ephemeral_tunnel(
            cfg,
            service_url=args.service_url,
            name=args.name,
            clear_connections=args.clear_connections,
            github_env_path=args.github_env,
            url_files=args.url_file,
        )
        print(f"Ready ephemeral Cloudflare tunnel {metadata['name']} -> https://{metadata['hostname']}")
        return 0
    if args.command == "destroy":
        tunnels, records = destroy_ephemeral_tunnel(cfg, name=args.name)
        print(f"Destroyed {tunnels} tunnel(s) and {records} DNS record(s) for {args.name}")
        return 0
    if args.command == "cleanup-stale":
        tunnels, records = cleanup_stale_resources(cfg, max_age_hours=args.max_age_hours)
        print(f"Cleaned up {tunnels} stale tunnel(s) and {records} stale DNS record(s)")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
