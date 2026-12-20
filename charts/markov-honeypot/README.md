# markov-honeypot on Kubernetes

The chart runs one Pod with two Gunicorn containers and a session worker. The API listens on
port 8080 and the dashboard binds to loopback only. A short init container
creates the SQLite schema before either server starts. The chart uses
one replica and Recreate upgrades, so expect downtime during a rollout.

The worker uses the shared database without an inbound port. Configure
`worker.enabled` and `worker.env` as described in the
[session guide](../../docs/sessions.md). Supply the optional telemetry
Secret only to the API using `telemetrySecret`.

Automatic honeytoken issuance is disabled by default. See the
[honeytoken guide](../../docs/honeytokens.md) for the optional
`honeytokens.decoyEnabled` and `honeytokens.ttlSeconds` settings.

The same worker computes behavioral fingerprints, actor suggestions and
automation indicators. See [analysis settings](../../docs/analysis.md)
for the optional worker environment variables.

See [technical signatures](../../docs/fingerprints.md) and
[integration settings](../../docs/integrations.md) for the optional
custom header list, worker notifications and private ingestion key.

## Install

Run from the repository root with Helm, kubectl and OpenSSL. All containers
use `ghcr.io/dmdutra/markov-honeypot:main` (Linux AMD64 and ARM64).
Wait for the first successful [image workflow](../../.github/workflows/container.yml)
on `main`. For anonymous pulls, make the GHCR package public. For a private
package, create a registry Secret in the namespace and configure
`imagePullSecrets` as shown under Configuration.

```sh
kubectl create namespace markov-honeypot
openssl rand -hex 32 | tr -d '\n' | kubectl -n markov-honeypot create secret generic markov-honeypot-admin \
  --from-file=ADMIN_PASSWORD=/dev/stdin

helm upgrade --install monitor ./charts/markov-honeypot \
  --namespace markov-honeypot --wait --timeout 5m
```

Skip namespace and Secret creation
if they already exist. The password must be nonempty with no trailing
newline. To use a managed Secret, set `admin.existingSecret` and
`admin.passwordKey`. Restart the Deployment after rotating the password.

## Upgrades

GitHub Actions publishes `main` on pushes to the main branch and preserves
Git tags such as `v1.2.3`. Each build also publishes `sha-<full commit SHA>`.
Pull requests run tests, lint the chart and build locally without publishing.

The default pull policy is `Always`. Existing Pods keep running when `main`
changes. To deploy a specific published commit, check it out and run:

```sh
helm upgrade monitor ./charts/markov-honeypot -n markov-honeypot \
  --set-string image.tag="sha-$(git rev-parse HEAD)" --wait
```

Include your usual values file if you customized the installation.
Set `image.repository` to use another registry.

## Verify

```sh
kubectl -n markov-honeypot get pods,pvc,svc
kubectl -n markov-honeypot port-forward deployment/monitor-markov-honeypot 8080:8080 8081:8081
```

In a second terminal, send a request and retrieve the generated password
in a private terminal. The second command prints the password.

```sh
curl -fsS http://127.0.0.1:8080/v1/models
kubectl -n markov-honeypot get secret markov-honeypot-admin -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d
echo
```

Open http://127.0.0.1:8081/ using `admin` and the password. Check that the
request appears in Recent Events. The port forward ends when the Pod
is replaced. Forward the Deployment directly since the Service serves
only the API.

## Configuration

See [values.yaml](values.yaml) for all settings. Example overrides for
a private registry and HTTPS API ingress, passed with `-f my-values.yaml`:

```yaml
imagePullSecrets:
  - name: registry-credentials
persistence:
  size: 10Gi
ingress:
  enabled: true
  className: nginx
  host: api.example.com
  tlsSecret: api-tls
```

Ingress requires an installed controller, DNS and a matching TLS Secret.
The default Service is ClusterIP. Configure isolation, ingress rate limits
and disk monitoring before exposing this honeypot.

### Client addresses behind an ingress

By default the dashboard reports the direct peer. Set top-level
`trustedProxies` to a comma-separated list of verified ingress addresses
(e.g. `"192.0.2.42/32,192.0.2.43/32"`). This overrides TRUSTED_PROXIES
from telemetrySecret. Trust only proxies that append a verified address
to X-Forwarded-For. Avoid shared node or Pod networks. Update the list
when proxy addresses change. Test with new requests and compare Source IP
with Peer IP in the event drawer. See [telemetry](../../docs/telemetry.md).

## Storage and removal

The default claim requests 5Gi from the default StorageClass. Choose
`persistence.storageClass` for a specific provisioner or set
`persistence.existingClaim` to mount an existing claim. Use a local or
block-backed filesystem supporting SQLite WAL, writable by UID/GID 10001.
Avoid shared network filesystems. The image excludes the development database.
The API and dashboard share storage and a Pod network namespace. Keep
the deployment at one replica. Back up the database and plan retention,
since events accumulate indefinitely.

```sh
helm uninstall monitor -n markov-honeypot
```

The PVC and externally created Secret remain. To reuse the generated
claim on reinstall, pass `--set persistence.existingClaim=monitor-markov-honeypot`.
Deleting the namespace also deletes its PVCs.

Set `preferRealIP: true` to prioritize X-Real-IP for new events from
`trustedProxies`. Only enable this if the ingress replaces client-supplied
X-Real-IP. Missing or invalid addresses fall back to X-Forwarded-For.

### Header inspection

To retain sanitized values for all headers except selected names, quote the
wildcard in YAML:

```yaml
headerPolicies:
  "*": keep
  x-internal: drop
  x-device-id: redact
```

Exact names override the wildcard. Sensitive names and likely credentials
remain masked under `keep`. Unknown headers can contain private data that
filters cannot recognize. Omit the wildcard to retain the safer defaults.

Set top-level `headerPolicies` to a map such as `{x-forwarded-for: keep, x-real-ip: keep}`
to store these values for new events. A nonempty map replaces HEADER_POLICIES
from telemetrySecret. Captured values may contain personal or internal network
information. Recording a header does not make it trustworthy or change client
address selection. Credential filters still apply.

### Global traffic map

See [IPinfo configuration](../../docs/ipinfo.md) for worker settings, privacy and cache behavior.
