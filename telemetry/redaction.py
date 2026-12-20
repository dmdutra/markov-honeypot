"""Fail closed for unknown fields. No parsing step follows external links."""
import json
import posixpath
import re
from urllib.parse import urlsplit

MASK = "[redacted]"
SENSITIVE = re.compile(
    r"auth|cookie|pass|secret|token|credential|session|signature|key|jwt|bearer|"
    r"csrf|xsrf|private|(?:^|[-_])(sid|sig|pwd|pin|otp|code)(?:$|[-_])", re.I
)
CREDENTIAL = re.compile(
    r"\b(?:basic|bearer|digest)\s+\S|\beyJ[\w-]+\.[\w-]+\.|"
    r"(?:token|pass(?:word)?|secret|key|session|credential|authorization)\s*[:=]|"
    r"[A-Za-z0-9_-]{32,}", re.I
)


def origin(value):
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return MASK
        host = url.hostname
        if CREDENTIAL.search(host) or not re.fullmatch(r"[a-z0-9.:_-]+", host, re.I):
            return MASK
        if ":" in host:
            host = f"[{host}]"
        return f"{url.scheme}://{host}" + (f":{url.port}" if url.port else "")
    except ValueError:
        return MASK


def clean(value):
    if CREDENTIAL.search(value) or "@" in value or "?" in value or "://" in value:
        return MASK
    return value[:512]


def paths(path):
    # Flask supplies the decoded path. Suppress likely identifier segments.
    parts = []
    hide_next = False
    for segment in path.split("/"):
        if not segment:
            parts.append("")
            continue
        sensitive = SENSITIVE.search(segment)
        hide = hide_next or ";" in segment or "%" in segment or (sensitive and "=" in segment)
        parts.append(MASK if hide else clean(segment))
        hide_next = bool(sensitive) and segment.lower() not in {"auth", "oauth", "authentication"}
    safe = "/".join(parts)[:180]
    normalized = posixpath.normpath("/" + safe.lstrip("/"))
    normalized = re.sub(r"(?<=/)(?:\d+|[a-fA-F0-9-]{32,36})(?=/|$)", ":id", normalized)
    return safe, normalized


def fields(pairs, allowed):
    result = {}
    for name, value in pairs:
        key = clean(name)[:80]
        keep = name.lower() in allowed and not SENSITIVE.search(name)
        result.setdefault(key, []).append(clean(value) if keep else MASK)
    return result


def body_fields(data, mimetype, allowed):
    if not allowed or mimetype != "application/json":
        return None
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    return {name: clean(str(value)) for name, value in obj.items()
            if name.lower() in allowed and not SENSITIVE.search(name)
            and isinstance(value, (str, int, float, bool))}
