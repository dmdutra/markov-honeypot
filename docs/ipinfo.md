# Global traffic and IPinfo

Security Overview → Global traffic plots approximate network locations for
the selected time range. Marker size reflects request volume. Amber means
one or more requests at that location were flagged. Hover, tap or focus a
marker for request, IP and alert counts. The map groups identical coordinates
and shows up to 500 locations. Coverage includes all mapped requests, even
outside the top 500. Event table filters do not change the map.

Open an event to inspect the available city, region, country, coordinates,
timezone, postal code, hostname, ASN and organization. IP geolocation can
point to a VPN, proxy or hosting network. It cannot establish a person's location.
The map uses bundled [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/)
1:110m country outlines (public domain). No external tiles or browser API keys
are used.

## Enable the worker

Lookups are off by default. Enabling them sends public client IPs from
new **and retained** telemetry to IPinfo over HTTPS. Review your privacy
policy and provider terms first. Verify the [trusted proxy configuration](telemetry.md)
before enabling enrichment. Private IPs, loopback and reserved addresses
are skipped. Only the worker needs outbound connectivity.

Choose one worker mode:

- `IPINFO_MODE=legacy` uses `https://ipinfo.io/{ip}/json` and parses
  [loc](https://ipinfo.io/developers/max-api) as latitude,longitude.
  Anonymous access is subject to provider availability and quota.
- `IPINFO_MODE=core` uses [Core](https://ipinfo.io/developers/code-snippets)
  at `https://api.ipinfo.io/lookup/{ip}` with a compatible IPINFO_TOKEN.
  It reads geo.latitude and geo.longitude.
- `IPINFO_MODE=off` stops new requests. Cached data remains available.

For local development run `IPINFO_MODE=legacy python app.py worker`.
For Helm, merge the following into your values and upgrade the release:

```yaml
worker:
  enabled: true
  env:
    IPINFO_MODE: legacy
```

For authenticated access create a dedicated Secret in the release namespace
with key `IPINFO_TOKEN`. Set `integrations.ipinfoSecret` to its name.
Restart the worker after changing the Secret. Keep tokens out of values files.

## Cache and troubleshooting

The migration seeds one SQLite entry per distinct recorded client IP.
The worker claims one lookup per cycle, at most once every two seconds
across workers. It releases the SQLite write lock before the HTTPS call.
Successful results have no automatic expiry. Repeated requests, dashboard
refreshes and restarts reuse the cache. Locations can become stale. A response
with network details but no coordinates is cached and omitted from the map.
Expired events are cleaned up by [prune](integrations.md), which also
removes unreferenced IP entries in batches.

A failed request is retried with increasing delay. HTTP 401, 403 or 429
pauses all lookups for an hour. Check credentials, quota and worker logs:

```sh
kubectl logs -n markov-honeypot deployment/monitor-markov-honeypot -c session-worker --tail=100
```

To inspect the cache without listing addresses, run this query on the
application database:

```sql
SELECT coalesce(error, CASE WHEN fetched IS NULL THEN 'pending'
       WHEN latitude IS NULL THEN 'no coordinates' ELSE 'mapped' END) AS state,
       count(*) FROM ipinfo_cache GROUP BY state;
```

## ASN, organization and country in tables

Events, sessions and behavioral fingerprints show the cached ASN, organization and country
of the client IP. External events reuse existing cache entries only. Actor
and technical fingerprint rows summarize the clients of linked sessions.
Honeytoken rows use activation IPs. Hover over a value marked `+N` to see
all known values for that column. A dash means the field is unavailable.
These columns describe network origins, not an individual's nationality.
