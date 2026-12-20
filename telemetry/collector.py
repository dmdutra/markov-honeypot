from .headers import client_ip, inspect_headers
from .redaction import body_fields, fields, paths


def collect(policy, *, peer, method, path, protocol, headers, query, body, mimetype,
            request_size, response_size, status, duration_ms, indicators, limited):
    path, normalized = paths(path)
    inventory = inspect_headers(headers, protocol, policy)
    values = inventory["headers"]
    forwarded = ",".join(v for k, v in headers if k.lower() == "x-forwarded-for")
    real_ip = None
    if policy.prefer_real_ip:
        candidates = [v for k, v in headers if k.lower() == "x-real-ip"]
        if len(candidates) == 1:
            real_ip = candidates[0]
    event = dict(ip=peer, method=method[:16], path=path, status=status,
                 signal=indicators[0] if indicators else "")
    details = dict(
        version=1, instance=policy.instance, protocol=protocol, normalized_path=normalized,
        client_ip=client_ip(peer, forwarded, policy.proxies, real_ip),
        query=fields(query, policy.query), request_bytes=request_size,
        response_bytes=response_size, duration_ms=round(duration_ms, 3),
        indicators=indicators, **inventory,
    )
    for name, field in (("host", "host"), ("user-agent", "user_agent")):
        if name in values:
            details[field] = values[name][0]
    selected = body_fields(body, mimetype, policy.body)
    if selected is not None:
        details["body"] = selected
    if limited:
        details["truncated"] = True
        details["header_count"] = None
        details.pop("fingerprints")
    return event, details
