# Console

Console is a static frontend. Business operations use the instance GraphQL API.

Installation stores issuer, login and console addresses independently in
`app.domain`, `app.login_domain` and `app.console_domain`. The server uses them
for first-party OAuth clients and allowed API origins. The installer accepts
the Console HTTPS origin without a path and automatically stores its `/console`
base URL. Installation also creates a public Console client with a random UUID
and stores it in `app.console_client_id`; startup only reconciles that existing
client. The runtime endpoint reads its ID from settings, without a fixed fallback.
Local development uses an ignored `public/config.json` fetched from the same
authenticated workload endpoint. The production image does not keep a copy:
Nginx proxies every `/console/config.json` request to Identity and serves it with
`Cache-Control: no-store`, so a reload always sees the current client ID,
addresses and scope.

When starting `pnpm dev:console` with `IDENTITY_CONSOLE_WORKLOAD_TOKEN` set,
the Vite development server proxies `/console/config.json` directly from
Identity's internal runtime-configuration endpoint. Alternatively, before
starting local development without that variable, fetch the public configuration
snapshot using the Console workload credential. The development configuration
reads it from `IDENTITY_CONSOLE_WORKLOAD_TOKEN`, which must be set when Identity
starts and must differ from Login's `IDENTITY_WORKLOAD_TOKEN`. The internal
address and credential stay in the local shell:

```sh
curl --fail --silent --show-error \
  --cacert config/tls/server.crt \
  --header "Authorization: Bearer $IDENTITY_CONSOLE_WORKLOAD_TOKEN" \
  "${IDENTITY_INTERNAL_API_URL:-https://localhost:5151}/internal/workloads/self/runtime-configuration" \
  --output apps/console/public/config.json
```

The development certificate in `config/tls/server.crt` is generated on first
start; elsewhere use a trusted internal certificate or its CA. The fetched
configuration contains public values only; it does not contain the workload token.

The file is a snapshot: refetch it whenever this repository changes the scopes
the Console requests, because a stale snapshot silently drops the newer request.
`scope` must stay `openid profile email *`, where `*` asks for every scope the
Console client may request. Without `self.read` the Console cannot read the
operator's account theme and keeps the system palette, and development logs
`[console] account theme is unavailable`.

## Container

See [Deployment — Docker Compose](../../deploy/README.md#docker-compose) for the
single-host Compose stack, or build the image from the repository root:

```sh
docker build -f deploy/docker/console.Dockerfile -t identity-console:local .
```

Configure a separate Console workload credential on Identity:

```yaml
internal:
  workloads:
    console:
      static_tokens:
        - file: /run/secrets/console-workload-token
```

Keep the existing `internal.workloads.login` authentication configured. Give
Console a different credential. Reusing one credential across workloads is
rejected. Kubernetes deployments may instead configure
`console.kubernetes_service_account` with `enabled: true` and an explicit
`audience`, `issuer`, `namespace`, and `service_account`, then mount a projected
token for that ServiceAccount into the Console container.

```sh
docker run --rm -p 8080:8080 \
  -e IDENTITY_INTERNAL_API_URL=https://identity:5151 \
  -e IDENTITY_WORKLOAD_TOKEN_FILE=/run/secrets/console-workload-token \
  -e IDENTITY_CA_FILE=/run/secrets/identity-ca.crt \
  --mount type=bind,source=/path/to/console-workload-token,target=/run/secrets/console-workload-token,readonly \
  --mount type=bind,source=/path/to/identity-ca.crt,target=/run/secrets/identity-ca.crt,readonly \
  identity-console:local
```

Each `/console/config.json` request makes Nginx call
`GET /internal/workloads/self/runtime-configuration` with the Console identity.
The response contains only browser-visible values; this identity cannot access
installation controls or Login client credentials, and the Console public client
has no client secret. Browser headers, cookies and request bodies are not
forwarded. Nginx publishes the response only when it has exactly the expected
Console fields; anything else, an unavailable Identity or a rejected credential
returns 503 with `Cache-Control: no-store` and the body
`{"error":"console_configuration_unavailable"}`. The credential file is reread on
every request, so a rotated projected token takes effect without a restart. The
credential never enters the served configuration, static assets or logs.
`IDENTITY_WORKLOAD_TOKEN` is also accepted when a mounted file is not used.

HTTPS and certificate verification are required for the internal calls by
default. For a trusted private HTTP listener, explicitly set
`IDENTITY_INTERNAL_API_ALLOW_HTTP=true`. Startup still waits for a valid
response before starting Nginx: it retries transient failures for a bounded
period and, before installation, retries a 404 until settings exist, rereading
projected credentials on each attempt. Rejected credentials or invalid responses
stop startup. Changing application domains or the Console client takes effect on
the next page load.

The non-root runtime listens on `PORT` (8080 by default; 8081 is reserved for
local health). HTTP is the default for an HTTPS ingress or reverse proxy. Set
`IDENTITY_CONSOLE_TLS_ENABLED=true` and mount the serving certificate and private
key at `/etc/identity/console-tls/tls.crt` and `tls.key` to serve HTTPS directly.
Missing, unreadable or mismatched TLS material prevents startup. The serving TLS
certificate is independent of `IDENTITY_CA_FILE`, which verifies Identity's
internal API. Entrypoint renders Nginx configuration under `/run/identity-console`
without modifying the read-only image. Use the installed `app.console_domain`
for public routing.
The image and development server serve `/console`, including assets, configuration
and OAuth callbacks; `/console/` redirects to `/console`. Forward `/console` without stripping its prefix. Direct
visits to nested routes return the SPA; missing assets remain 404. The Console
may share the Login origin, with `/account` owned by Login.
Route the public issuer's `/graphql` path to Identity's GraphQL listener. Health
checks use the container-local `http://127.0.0.1:8081/health`. Kubernetes readiness
uses `/health/ready` on the application port with the selected HTTP/HTTPS scheme. A read-only root
filesystem is supported with writable `/tmp` and `/run/identity-console` mounts.

The image workflow publishes `ghcr.io/<owner>/<repository>-console` for both
`linux/amd64` and `linux/arm64`, using the same release tag as Identity and Login.

## Authentication flows

Fresh authentication opens a centered browser popup, approximately 520 by 720
CSS pixels, while the workspace remains mounted. The callback is bound to the
current user, state, callback origin and popup window. Closing it preserves the
previous usable session. Success refreshes authorization data without replaying
a mutation. A blocked popup offers a user-triggered retry or full-page fallback.
Account switching uses a separate `prompt=select_account` flow.

No iframe is used for authentication. Development/preview deny page framing;
static hosts can apply `public/_headers`, or their equivalent HTTP header
configuration, to deny framing in production as well.
