"""Environment-backed collection policy, validated once at startup."""
import json
import os
import re
from dataclasses import dataclass
from ipaddress import ip_network

STABLE = "user-agent,accept,accept-language,accept-encoding,sec-ch-ua,sec-ch-ua-platform"


@dataclass(frozen=True)
class Policy:
    instance: str
    request_bytes: int
    header_bytes: int
    event_bytes: int
    proxies: tuple
    headers: dict
    fingerprint: frozenset
    query: frozenset
    body: frozenset
    key: bytes
    prefer_real_ip: bool


def load_policy(env=None):
    env = os.environ if env is None else env

    def names(key, default=""):
        return frozenset(v.strip().lower() for v in env.get(key, default).split(",") if v.strip())

    def limit(key, default, minimum):
        value = int(env.get(key, default))
        if not minimum <= value <= 16 * 1024 * 1024:
            raise ValueError(f"Invalid {key}")
        return value

    rules = json.loads(env.get("HEADER_POLICIES", "{}"))
    if not isinstance(rules, dict):
        raise ValueError("HEADER_POLICIES must be a JSON object")
    policies = {}
    for name, action in rules.items():
        if not re.fullmatch(r"[a-zA-Z0-9-]+|\*", name) or action not in ("keep", "redact", "drop", "hmac"):
            raise ValueError("Invalid header policy")
        policies[name.lower()] = action
    key = env.get("TELEMETRY_HMAC_KEY", "").encode()
    if "hmac" in policies.values() and len(key) < 32:
        raise ValueError("HMAC requires TELEMETRY_HMAC_KEY of at least 32 bytes")
    proxies = tuple(ip_network(value) for value in names("TRUSTED_PROXIES"))
    if any(network.prefixlen == 0 for network in proxies):
        raise ValueError("Trusted proxy networks must be restricted")
    return Policy(
        env.get("HONEYPOT_INSTANCE", "local")[:64],
        limit("REQUEST_MAX_BYTES", 65536, 1),
        limit("HEADER_MAX_BYTES", 16384, 1),
        limit("EVENT_MAX_BYTES", 32768, 4096),
        proxies, policies, names("FINGERPRINT_HEADERS", STABLE),
        names("QUERY_KEEP_FIELDS"), names("BODY_KEEP_FIELDS"), key,
        env.get("PREFER_REAL_IP") == "1",
    )
