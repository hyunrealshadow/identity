"""Conformance test plan configurations."""

import base64
from copy import deepcopy
import os
import uuid

DISCOVERY_URL = "https://identity:5150/.well-known/openid-configuration"


def client_global_id(oid: str) -> str:
    """Encode a client UUID as the OAuth/OIDC Client Global ID."""
    raw = b"Client:" + uuid.UUID(oid).bytes
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
RESPONSE_TYPES = (
    "code",
    "id_token",
    "id_token token",
    "code id_token",
    "code token",
    "code id_token token",
)
RESPONSE_TYPE_PROFILES = {
    "dynamic", "third-party-init", "rp-init-logout", "session", "backchannel", "frontchannel",
}


def conformance_case_id(profile: str, response_type: str | None = None) -> str:
    if profile in RESPONSE_TYPE_PROFILES:
        return profile + "-" + (response_type or "code").replace("_", "-").replace(" ", "-")
    return profile


PLANS = {
    "dynamic": {
        "alias": "identity-dynamic",
        "description": "Identity server Dynamic OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
    },
    "basic": {
        "alias": "identity",
        "description": "Identity server Basic OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000001-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secret-at-least-32-bytes",
        },
        "client2": {
            "client_id": client_global_id("00000007-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000002-0000-0000-0000-000000000001"),
            "client_secret": "conformance-secret-2",
        },
    },
    "implicit": {
        "alias": "identity",
        "description": "Identity server Implicit OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000003-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secret",
        },
        "client2": {
            "client_id": client_global_id("00000008-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000004-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secret-2",
        },
    },
    "hybrid": {
        "alias": "identity",
        "description": "Identity server Hybrid OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000005-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secret",
        },
        "client2": {
            "client_id": client_global_id("00000009-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000006-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secret-2",
        },
    },
    "config": {
        "alias": "identity-config",
        "description": "Identity server Config OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000001-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secret-at-least-32-bytes",
        },
        "client2": {
            "client_id": client_global_id("00000007-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000002-0000-0000-0000-000000000001"),
            "client_secret": "conformance-secret-2",
        },
    },
    "formpost-basic": {
        "alias": "identity-formpost-basic",
        "description": "Identity server Form Post Basic OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000001-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secret-at-least-32-bytes",
        },
        "client2": {
            "client_id": client_global_id("00000007-0000-0000-0000-000000000001"),
            "client_secret": "conformance-basic-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000002-0000-0000-0000-000000000001"),
            "client_secret": "conformance-secret-2",
        },
    },
    "formpost-implicit": {
        "alias": "identity-formpost-implicit",
        "description": "Identity server Form Post Implicit OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000003-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secret",
        },
        "client2": {
            "client_id": client_global_id("00000008-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000004-0000-0000-0000-000000000001"),
            "client_secret": "conformance-implicit-secret-2",
        },
    },
    "formpost-hybrid": {
        "alias": "identity-formpost-hybrid",
        "description": "Identity server Form Post Hybrid OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000005-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secret",
        },
        "client2": {
            "client_id": client_global_id("00000009-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secondary-secret",
        },
        "client_secret_post": {
            "client_id": client_global_id("00000006-0000-0000-0000-000000000001"),
            "client_secret": "conformance-hybrid-secret-2",
        },
    },
    "third-party-init": {
        "alias": "identity-3rdparty-init-login",
        "description": "Identity server 3rd Party-Init OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000012-0000-0000-0000-000000000001"),
            "client_secret": "conformance-all-flows-secret-at-least-32-bytes",
        },
    },
    "rp-init-logout": {
        "alias": "identity-rp-init-logout",
        "description": "Identity server RP-Initiated Logout OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000012-0000-0000-0000-000000000001"),
            "client_secret": "conformance-all-flows-secret-at-least-32-bytes",
        },
    },
    "session": {
        "alias": "identity-session",
        "description": "Identity server Session Management OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000012-0000-0000-0000-000000000001"),
            "client_secret": "conformance-all-flows-secret-at-least-32-bytes",
        },
    },
    "backchannel": {
        "alias": "identity-backchannel",
        "description": "Identity server Back-Channel Logout OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000010-0000-0000-0000-000000000001"),
            "client_secret": "conformance-backchannel-secret",
        },
    },
    "frontchannel": {
        "alias": "identity-frontchannel",
        "description": "Identity server Front-Channel Logout OP conformance",
        "server": {"discoveryUrl": DISCOVERY_URL},
        "client": {
            "client_id": client_global_id("00000011-0000-0000-0000-000000000001"),
            "client_secret": "conformance-frontchannel-secret",
        },
    },
}


def get_plan(profile: str, identity_url: str | None = None) -> dict:
    if profile not in PLANS:
        msg = f"Unknown profile: {profile}"
        raise ValueError(msg)
    plan = deepcopy(PLANS[profile])
    alias = os.environ.get("CONFORMANCE_ALIAS")
    if alias:
        plan["alias"] = alias
    if identity_url:
        plan["server"]["discoveryUrl"] = (
            identity_url.rstrip("/") + "/.well-known/openid-configuration"
        )
    return plan


def ci_cases() -> list[dict]:
    return [
        {
            "id": conformance_case_id(profile, response_type),
            "profile": profile,
            "response_type": response_type,
        }
        for profile in PLANS
        for response_type in (RESPONSE_TYPES if profile in RESPONSE_TYPE_PROFILES else ("",))
    ]


__all__ = [
    "PLANS", "get_plan", "DISCOVERY_URL", "RESPONSE_TYPES", "RESPONSE_TYPE_PROFILES",
    "ci_cases", "client_global_id", "conformance_case_id",
]
