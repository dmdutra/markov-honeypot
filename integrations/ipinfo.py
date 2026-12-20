"""Opt-in IPinfo enrichment. Never contact the provider on an HTTP request."""
import http.client
import ipaddress
import json
import logging
import os
import time
from contextlib import closing


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS ipinfo_cache(
            ip TEXT PRIMARY KEY, due INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0,
            fetched INTEGER, data TEXT, latitude REAL, longitude REAL, error TEXT);
        CREATE INDEX IF NOT EXISTS ipinfo_due ON ipinfo_cache(due) WHERE due IS NOT NULL;
        CREATE TABLE IF NOT EXISTS ipinfo_limit(id INTEGER PRIMARY KEY, next_call INTEGER);
        INSERT OR IGNORE INTO ipinfo_limit VALUES(1,0);
        CREATE TRIGGER IF NOT EXISTS queue_ipinfo AFTER INSERT ON http_telemetry
        WHEN NEW.client_ip IS NOT NULL BEGIN
            INSERT OR IGNORE INTO ipinfo_cache(ip) VALUES(NEW.client_ip);
        END;
    """)
    with db:
        if db.execute("INSERT OR IGNORE INTO intelligence_migrations VALUES ('ipinfo-v1')").rowcount:
            db.execute("""INSERT OR IGNORE INTO ipinfo_cache(ip)
                          SELECT DISTINCT client_ip FROM http_telemetry WHERE client_ip IS NOT NULL""")


def public(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and '%' not in value and not getattr(ip, 'ipv4_mapped', None))


def normalize(payload, ip):
    if not isinstance(payload, dict) or ipaddress.ip_address(payload.get('ip', '')) != ipaddress.ip_address(ip):
        raise ValueError("Unexpected response")
    geo = payload.get('geo') or payload
    network = payload.get('as') or {}
    if not isinstance(geo, dict) or not isinstance(network, dict):
        raise ValueError("Unexpected schema")
    data = {key: geo.get(key) for key in ('city', 'region', 'country', 'timezone', 'postal')}
    data.update(hostname=payload.get('hostname'), country_code=geo.get('country_code'),
                org=payload.get('org') or network.get('name'), asn=network.get('asn'))
    data = {k: v[:200] for k, v in data.items() if isinstance(v, str) and v}
    if 'org' in data and data['org'].startswith('AS') and data['org'].split()[0][2:].isdigit():
        data.setdefault('asn', data['org'].split()[0])
    if 'loc' in payload:
        lat, lon = map(float, str(payload['loc']).split(','))
    elif 'latitude' in geo and 'longitude' in geo:
        lat, lon = float(geo['latitude']), float(geo['longitude'])
    else:
        if not data:
            raise ValueError("Missing IP data")
        return data, None, None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("Invalid coordinates")
    data['loc'] = f'{lat},{lon}'
    return data, lat, lon


def lookup(ip, token, core):
    host = 'api.ipinfo.io' if core else 'ipinfo.io'
    path = f'/lookup/{ip}' if core else f'/{ip}/json'
    headers = {'Accept': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    with closing(http.client.HTTPSConnection(host, timeout=3)) as conn:
        conn.request('GET', path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            return response.status, None
        return 200, json.loads(response.read(32768))


def process(db):
    mode = os.getenv('IPINFO_MODE', 'off')
    if mode not in ('legacy', 'core'):
        return
    now = int(time.time())
    with db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT next_call FROM ipinfo_limit WHERE id=1').fetchone()[0] > now:
            return
        rows = db.execute("""SELECT ip, attempts FROM ipinfo_cache WHERE due<=?
                             ORDER BY due LIMIT 100""", (now,)).fetchall()
        for ip, attempts in rows:
            if public(ip):
                break
            db.execute("UPDATE ipinfo_cache SET due=NULL,error='non-public' WHERE ip=?", (ip,))
        else:
            return
        # Claim before releasing the writer lock. Recover abandoned claims after 5 minutes.
        lease = now + 300
        db.execute('UPDATE ipinfo_cache SET due=? WHERE ip=?', (lease, ip))
        db.execute('UPDATE ipinfo_limit SET next_call=? WHERE id=1', (now + 2,))

    error = None
    pause = 0
    try:
        status, payload = lookup(ip, os.getenv('IPINFO_TOKEN'), mode == 'core')
        if status == 200:
            data, lat, lon = normalize(payload, ip)
        else:
            error = f'HTTP {status}'
            pause = 3600 if status in (401, 403, 429) else 30
    except (OSError, http.client.HTTPException, ValueError, TypeError, OverflowError, RecursionError) as exc:
        error, pause = type(exc).__name__, 30
    with db:
        if error:
            logging.warning("IPinfo lookup failed: %s", error)
            retry = now + max(pause, 300 * 2**min(attempts, 8))
            db.execute("""UPDATE ipinfo_cache SET attempts=attempts+1,error=?,due=?
                          WHERE ip=? AND due=?""", (error, retry, ip, lease))
            db.execute('UPDATE ipinfo_limit SET next_call=max(next_call,?)', (now + pause,))
        else:
            db.execute("""UPDATE ipinfo_cache SET data=?,latitude=?,longitude=?,fetched=?,
                          error=NULL,due=NULL WHERE ip=? AND due=?""",
                       (json.dumps(data), lat, lon, now, ip, lease))


def detail(db, ip):
    row = db.execute("SELECT data,fetched FROM ipinfo_cache WHERE ip=? AND data IS NOT NULL",
                     (ip,)).fetchone()
    return dict(json.loads(row[0]), fetched=row[1]) if row else None


def traffic(db, start, end):
    rows = db.execute("""
        WITH locations AS (
          SELECT c.latitude lat,c.longitude lon,min(c.data) info,count(*) requests,
                 count(DISTINCT c.ip) sources,count(nullif(e.signal,'')) flagged
          FROM events e JOIN http_telemetry t ON t.event_id=e.id
          JOIN ipinfo_cache c ON c.ip=t.client_ip
          WHERE e.created>=? AND e.created<? AND c.latitude IS NOT NULL
          GROUP BY c.latitude,c.longitude)
        SELECT *,sum(requests) OVER () mapped,count(*) OVER () locations FROM locations
        ORDER BY requests DESC,lat,lon LIMIT 500""", (start, end)).fetchall()
    points = []
    for row in rows:
        info = json.loads(row['info'])
        label = ', '.join(info[k] for k in ('city', 'country') if info.get(k)) or info['loc']
        points.append(dict(label=label, x=round((row['lon']+180)/3.6, 4),
                           y=round((90-row['lat'])/1.8, 4), requests=row['requests'],
                           sources=row['sources'], flagged=row['flagged']))
    return dict(points=points, mapped=rows[0]['mapped'] if rows else 0,
                locations=rows[0]['locations'] if rows else 0)


# Only fetch cached network data for the current page. Grouped rows can
# represent several networks, including multiple IPs in the same ASN.
_GROUPS = {
    "actors": ("m.actor_id", "actor_sessions m JOIN attack_sessions s ON s.id=m.session_id", "s.client"),
    "technical": ("m.fingerprint_id", "session_fingerprints m JOIN attack_sessions s ON s.id=m.session_id", "s.client"),
    "honeytokens": ("h.token_id", "honeytoken_events h JOIN http_telemetry t USING(event_id)", "t.client_ip"),
}


def enrich_page(db, rows, *, ip_field=None, group=None):
    if not rows:
        return
    if group:
        key, source, address = _GROUPS[group]
        source += f" JOIN ipinfo_cache c ON c.ip={address}"
        field = "id"
    else:
        key, source, field = "c.ip", "ipinfo_cache c", ip_field
    values = {row[field]: (set(), set(), set()) for row in rows}
    placeholders = ",".join("?" for _ in values)
    for identifier, asn, org, country in db.execute(f"""
            SELECT DISTINCT {key}, json_extract(c.data,'$.asn'), json_extract(c.data,'$.org'),
                   coalesce(json_extract(c.data,'$.country'),json_extract(c.data,'$.country_code'))
            FROM {source} WHERE {key} IN ({placeholders}) AND c.data IS NOT NULL""",
            tuple(values)):
        networks, organizations, countries = values[identifier]
        if asn:
            networks.add(asn)
        if org:
            # Legacy IPinfo includes the ASN in the organization string.
            name = org.removeprefix(asn + " ").strip() if asn else org
            if name and name != asn:
                organizations.add(name)
        if country:
            countries.add(country)
    for row in rows:
        networks, organizations, countries = values[row[field]]
        if group:
            row.update(asns=sorted(networks), orgs=sorted(organizations), countries=sorted(countries))
        else:
            row.update(asn=next(iter(networks), None), org=next(iter(organizations), None),
                       country=next(iter(countries), None))
