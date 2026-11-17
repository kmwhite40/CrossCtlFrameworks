# Production deployment preconditions

Concord enforces several controls that depend on how it is *deployed*, not just
how it is configured. This runbook records those preconditions so they are not
discovered during an outage.

Everything here applies when `CCF_ENV` is **not** one of `dev`, `local`, `test`
(see `config.is_dev_env`). In a dev environment all of it is relaxed so local
work and the Concord Reader stay frictionless.

---

## 1. TLS must terminate in front of Concord

**Why:** outside a dev environment, session cookies are issued with the `Secure`
attribute (`config.is_dev_env` drives this at every cookie site). A browser will
not send a `Secure` cookie back over plaintext HTTP, so if Concord is reachable
over `http://` in a non-dev environment, **sign-in fails silently** — the user
posts valid credentials, receives a cookie, is redirected, arrives
unauthenticated, and bounces back to `/login` with no error message.

This is the correct behaviour: the alternative is transmitting a session token
in the clear. It is called out here because the failure mode looks like a broken
login rather than a missing proxy.

**Requirements**

- Terminate TLS at an upstream reverse proxy, load balancer, or ingress.
- Forward `X-Forwarded-Proto: https` and `X-Forwarded-For`.
- Concord binds `0.0.0.0:8000` inside its container by design; it must **not**
  be published directly to an untrusted network. Publish the proxy instead.
- HSTS is emitted automatically outside dev
  (`max-age=31536000; includeSubDomains`), so the origin must stay on HTTPS once
  a browser has seen that header.

Concord logs a `config.insecure_default` warning at startup restating this. It
is a warning rather than a hard failure because the process cannot observe
whether an upstream proxy terminates TLS — failing closed would make Concord
unbootable behind a *correct* proxy.

**Verification**

```bash
# Expect: HTTP/2 200, a Strict-Transport-Security header, and on login a
# Set-Cookie carrying both "Secure" and "HttpOnly".
curl -sSI https://concord.example.gov/healthz
```

If a deployment genuinely must run without TLS (an isolated lab, for example),
set `CCF_ENV=dev`. Do not remove the `Secure` attribute — that would weaken the
control for every deployment.

---

## 2. `/metrics` requires authentication

Outside dev, `/metrics` is behind the auth gate by default
(`CCF_METRICS_REQUIRE_AUTH=true`). The endpoint discloses route inventory,
request volumes and error rates, which is reconnaissance material.

**Preferred — authenticate the scraper.** Issue an API token for a dedicated
low-privilege account (`ccf user-create …` prints the token once) and give
Prometheus:

```yaml
scrape_configs:
  - job_name: concord
    scheme: https
    metrics_path: /metrics
    static_configs:
      - targets: ["concord.example.gov"]
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/concord-token   # not inline in the config
```

The Grafana dashboard in `deploy/grafana/fedramp20x-dashboard.json` works
unchanged — it reads from the Prometheus datasource, not from Concord directly.

**Fallback — reopen the endpoint.** Only where `/metrics` is already restricted
at the network layer (a private scrape interface or a NetworkPolicy):

```bash
CCF_METRICS_REQUIRE_AUTH=false
```

This is a documented acceptance of the disclosure risk, and Concord logs a
startup warning whenever it is set.

---

## 3. Migrations must run before the new image serves traffic

`migrator` runs `alembic upgrade head` and the `api` service waits on it
(`service_completed_successfully`). After adding or pulling migrations, the
**migrator image must be rebuilt too** — rebuilding only `api` leaves the
migrator running older code and the schema silently behind:

```bash
docker compose build api migrator
docker compose up -d
```

Migration `0065_user_session_version` adds `ccf.users.session_version`, which
backs session revocation (AC-12). Until it is applied, principal lookup queries
a column that does not exist and **every authenticated request fails**. Session
tokens issued before the change carry no version claim and read as `0`, matching
the column default, so applying it does not log active users out.

---

## 4. Configuration that refuses startup

`config.enforce_secure_config` raises and refuses to boot outside dev when any
of these is true:

| Condition | Fix |
|---|---|
| `CCF_AUTH_ENABLED` is false | set it to `true` |
| session secret is the shipped default | set `CCF_AUTH_SESSION_SECRET` to a long random value |
| `CCF_API_CORS_ORIGINS` is `["*"]` | list explicit origins |

Generate the session secret with a CSPRNG and supply it through your secret
manager — never commit it:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Rotating `CCF_AUTH_SESSION_SECRET` invalidates every existing session cookie,
which is the intended behaviour after a suspected compromise.
