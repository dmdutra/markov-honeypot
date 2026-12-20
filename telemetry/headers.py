import hashlib
import hmac
import json
import re
from ipaddress import ip_address

from .redaction import MASK, SENSITIVE, clean, origin

SAFE = set("""accept accept-encoding accept-language content-type user-agent host
origin referer sec-ch-ua sec-ch-ua-platform sec-fetch-site sec-fetch-mode
sec-fetch-dest sec-fetch-user connection cache-control pragma content-length
upgrade-insecure-requests dnt""".split())
STANDARD = SAFE | set("""authorization proxy-authorization cookie set-cookie forwarded
x-forwarded-for x-real-ip transfer-encoding via range if-none-match if-modified-since
accept-charset content-encoding te upgrade expect date trailer""".split())
VOLATILE = re.compile(r"date|time|nonce|trace|request-?id|correlation-?id|content-length|"
                      r"forwarded|real-ip|^host$|^referer$|^origin$|^connection$", re.I)


def client_ip(peer, forwarded, proxies, real_ip=None):
    if not proxies:
        return peer
    try:
        current = ip_address(peer)
        if not any(current in network for network in proxies):
            return peer
        if real_ip and "%" not in real_ip:
            try:
                return str(ip_address(real_ip.strip()))
            except ValueError:
                pass  # Fall back to the verified forwarding chain.
        if not forwarded:
            return peer
        for item in reversed(forwarded.split(",")):
            if not any(current in network for network in proxies):
                break
            if "%" in item:
                return peer
            current = ip_address(item.strip())
        return str(current)
    except ValueError:
        return peer


def digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def inspect_headers(pairs, protocol, policy):
    values = {}
    stable = {}
    for raw_name, raw in pairs:
        name = raw_name.lower()
        default = policy.headers.get("*", "keep" if name in SAFE else "redact")
        action = policy.headers.get(name, default)
        if action == "drop":
            continue
        if action == "hmac":
            value = "hmac-sha256:" + hmac.new(
                policy.key, (name + "\0" + raw).encode(), hashlib.sha256
            ).hexdigest()
        elif action == "redact" or SENSITIVE.search(name):
            value = MASK
        elif name == "user-agent":
            # Keep bot descriptions while removing URL paths, credentials and queries.
            agent = re.sub(
                r"https?://[^\s)]+", lambda match: origin(match.group()).split("://")[-1],
                raw, flags=re.I,
            )
            value = clean(agent)
        elif name in ("referer", "origin") or raw.lower().startswith(("http://", "https://")):
            value = origin(raw)
        else:
            value = clean(raw)
        values.setdefault(name, []).append(value)
        if (name in policy.fingerprint and not VOLATILE.search(name)
                and action == "keep" and value != MASK):
            stable.setdefault(name, []).append(" ".join(value.split()).lower())

    names = sorted(values)
    features = {name: sorted(items) for name, items in stable.items()}
    return dict(
        header_names=names, header_count=len(names), headers=values,
        standard_headers=sorted(STANDARD.intersection(names)),
        custom_headers=sorted(set(names) - STANDARD),
        fingerprints={"version": "sha256-v1", "header_names": digest(names),
                      "http": digest([protocol, features]), "features": sorted(features)},
    )
