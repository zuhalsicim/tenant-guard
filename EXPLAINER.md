# tenant-guard, explained

A plain-language tour, for explaining the project out loud.

## The problem in one paragraph

A cloud that serves many customers (tenants) from one service and one database has two jobs on every
request: know **who** is calling (authentication) and make sure they only ever touch **their own
tenant's** data (isolation). Getting the first wrong lets strangers in; getting the second wrong lets one
customer read another customer's data, which is the worst failure such a platform can have. tenant-guard
is a small library that does both for FastAPI services, and `inference_gateway` is a realistic service
that uses it: an OpenAI-compatible API in front of an LLM server that bills tokens per tenant.

## The parts

**Keycloak** is the identity provider. Users log in there; Keycloak hands out *access tokens*: signed JSON
(JWT) that says who the user is (`sub`), who issued it (`iss`), which API it is for (`aud`), when it
expires (`exp`), their roles, and, through a mapper on the `tenant_id` user attribute, which tenant they
belong to. In this project the realm is defined in `keycloak/make_realms.py`.

**JWKS cache** (`auth/jwks.py`). Keycloak signs tokens with a private key and publishes the matching public
keys at a URL (the JWKS, "JSON Web Key Set"). Each key has an id (`kid`), and each token says in its header
which `kid` signed it. The gateway downloads the key set once and keeps it for 5 minutes, so normal
requests need no network call.

**Token validator** (`auth/tokens.py`). For each token: read the header, refuse any algorithm that is not
asymmetric (stops `alg=none` and the HS256 trick), find the key by `kid`, verify the signature, then check
issuer, audience, expiry, not-before, issued-at (30 s clock tolerance), that it is an access token and not
an ID token (`typ: Bearer`), and that it names a well-formed tenant. Out comes a `Principal`: subject,
tenant, roles.

**RBAC** (`rbac.py`). Keycloak roles (`viewer`, `member`, `admin`, `service`) map to permissions
(`usage:read`, `inference:invoke`, ...). Endpoints only ever ask for a permission: `require("usage:read")`.
That way a new role is a config change, not a code change.

**Tenant filter** (`tenancy/orm.py`, layer 1). A SQLAlchemy session event adds
`WHERE tenant_id = <caller's tenant>` to every ORM `SELECT`, `UPDATE` and `DELETE` on tenant tables,
including relationship loads and `session.get()`. A second event checks every write: new rows are stamped
with the caller's tenant, and changing or deleting another tenant's row raises an error.

**Row-level security** (`tenancy/rls.py`, layer 2). PostgreSQL itself refuses rows of other tenants. Each
tenant table has a policy `tenant_id = current_setting('app.tenant_id')`, and at the start of every
transaction the session runs `SELECT set_config('app.tenant_id', 'acme', true)` (the same as
`SET LOCAL app.tenant_id = 'acme'`, but with a bind parameter, so no SQL injection).

**Rate limiter** (`ratelimit.py`). A token bucket per tenant in Redis: each tenant has, say, 60 tokens,
refilled at 1 per second; each request takes one. A small Lua script does read-refill-take-write in one
atomic step in Redis, so ten gateway replicas share one bucket per tenant without races.

**Client credentials** (`auth/client_credentials.py`). The gateway itself calls the upstream LLM server
and must prove who *it* is. It logs in to Keycloak with its own client id and secret (OAuth2 client
credentials grant), caches the token until shortly before expiry, and fetches a new one if the upstream
answers 401. It is an `httpx.Auth`, so it plugs into any `httpx.AsyncClient`.

**The gateway** (`inference_gateway/app.py`). `POST /v1/chat/completions` (with streaming), `GET
/v1/models`, usage endpoints (`/v1/usage`, `/summary`, get, annotate, delete), `/metrics`, `/healthz`,
`/readyz`. Usage records land in PostgreSQL under the caller's tenant.

**Observability.** Prometheus metrics (requests by route template, latency histogram, aggregate tokens by
model and kind with no tenant label on the unauthenticated `/metrics` endpoint, refusals by reason, upstream
errors) and OpenTelemetry traces with `tenant.id` on the request span. Tracing is off unless
`GATEWAY_OTEL_ENABLED=true`; spans then go over OTLP/HTTP to a collector.

**Deployment.** A Dockerfile (non-root user, one image for gateway, migration and fake upstream), a Helm
chart (Keycloak URL, secret references, probes, resources, a migration Job as a pre-install hook, PDB,
optional HPA and ServiceMonitor), and an Argo CD `Application` that points at the chart in Git: GitOps
means the cluster follows the repository; a merge deploys, a revert rolls back.

## Why both the app filter and RLS?

Because each one fails in a way the other covers.

- The **app filter** only sees ORM queries. Raw SQL (`text("SELECT ...")`), a query that opted out of the
  filter by mistake, or a future code path that bypasses the ORM are invisible to it.
- **RLS** sees every query, whatever produced it. But it is silent: a missing row just looks like "not
  found", it gives no clear error, and it depends on the database role being set up right.

So the app filter gives correct behaviour and clear errors, and RLS is the safety net. The isolation
experiment (`scripts/isolation_matrix.py`) proves the point by switching each layer off: with only the
app filter, the deliberately buggy raw-SQL endpoints leak; with RLS on, nothing leaks, even with the app
filter off. The "neither" row shows the experiment does detect leaks when there are any (and the only
thing still holding then is RBAC and the token-derived tenant).

Three details that make RLS actually work:

1. **`FORCE ROW LEVEL SECURITY`**: without it the table *owner* skips the policies.
2. **A plain application role**: superusers and roles with `BYPASSRLS` always skip RLS. The migration
   creates `tg_app` with `NOSUPERUSER NOBYPASSRLS`; a test checks it.
3. **Transaction-scoped setting**: `set_config(..., true)` ends with the transaction. With plain `SET`, a
   pooled connection would still carry tenant A's id when the next request (tenant B) borrows it. And if
   no tenant is set, `NULLIF(current_setting('app.tenant_id', true), '')` is NULL, `tenant_id = NULL` is
   never true, so the answer is zero rows (fail closed).

## How JWKS rotation works

Keys must be replaced from time to time (policy, or a leak). Keycloak does it like this:

1. A new key is added with higher priority. New tokens are signed with it (new `kid`).
2. The old key becomes *passive*: still published, no longer signing. Tokens issued before the rotation
   stay valid until they expire.
3. Later the old key is deleted and disappears from the JWKS.

The gateway follows without a restart:

- A token with a `kid` it has not seen triggers **one** refresh of the key set. The new key is found and
  the token accepted.
- That refresh is rate-limited (at most once per 10 s), so an attacker sending tokens with random `kid`s
  cannot make the gateway hammer Keycloak.
- Each refresh *replaces* the key set, so once Keycloak drops the old key, the next refresh (at the latest
  after the 5-minute cache time) drops it too, and old tokens are refused.
- If Keycloak is down, the cached keys keep working for up to an hour past their expiry; after that,
  requests get 503 instead of being accepted on keys nobody can confirm.
- Many requests arriving with a cold cache share one fetch (a lock with "single flight").

The token experiment does exactly this against a real Keycloak through its admin API: add a key, make the
old one passive, check both tokens are accepted, delete the old key, check the old token is refused.

## Walk me through a request

"Alice from tenant acme sends `POST /v1/chat/completions` with a bearer token."

1. **Authenticate.** FastAPI's `HTTPBearer` reads the header. The validator looks at the `kid`, takes the
   key from the cache, checks signature, issuer, audience, expiry, `typ` and the `tenant_id` claim. Alice
   becomes `Principal(subject=..., tenant_id="acme", roles={"member"})`. FastAPI caches this per request,
   so it happens once even though several dependencies need it.
2. **Authorise.** `require("inference:invoke")`: member has it, viewer would get 403. This runs before the
   rate limit, so refused callers don't use up the tenant's budget.
3. **Rate limit.** One token from the bucket `tg:rl:acme` in Redis; if empty, 429 with `Retry-After`.
4. **Tenant session.** A database session bound to `acme`. No connection is taken yet; it is opened lazily.
5. **Upstream call.** The gateway sends the request on with its *own* service token (client credentials)
   and `X-Tenant-ID: acme`, taken from the token. Whatever `X-Tenant-ID` Alice sent is ignored.
6. **Meter.** The response's `usage` (prompt and completion tokens) becomes a row in `usage_records`. The
   session runs `set_config('app.tenant_id', 'acme', true)`, the flush stamps `tenant_id = 'acme'`, RLS's
   `WITH CHECK` would refuse any other value. Prometheus increments the aggregate token counter by model and
   kind (never labelled by tenant, so unauthenticated `/metrics` scrapes do not expose per-tenant totals).
7. **Respond.** The upstream's JSON goes back unchanged, plus `X-Request-ID` and the rate-limit headers.

For `stream: true` the gateway relays the server-sent events chunk by chunk, always asks the upstream for
a final usage chunk, and writes the usage row when the stream ends. The write sits in a `finally` block
shielded from cancellation, so a client that hangs up mid-stream is still metered: the completion tokens
are counted from the chunks relayed so far and the row is marked `estimated`
(`test_client_hanging_up_mid_stream_is_still_metered`).

## The three measured results

1. **Isolation matrix**: 3 tenants x 3 roles x every read and write endpoint, plus the deliberately buggy
   ones, against every other tenant's records, in four configurations. Figures in the README.
2. **Token rejection**: one request per token: expired, not yet valid, wrong audience, wrong issuer,
   unknown kid, signed by a different key, tampered signature, tampered payload, `alg=none`, HS256 with
   the public key, missing claims, ID token, missing tenant, missing role, rotated-out key, plus good
   tokens as controls. Once with forged tokens (in-process issuer), once with real Keycloak tokens.
3. **Overhead**: token validation with a warm cache is a fraction of a millisecond (one RSA signature
   check); a cold cache costs one HTTP fetch of the key set; `set_config` adds one statement to the
   transaction.

## Questions and short answers

**Why not just trust a `X-Tenant-ID` header?** Anyone can set a header. The tenant must come from
something signed by the identity provider: the token. The experiment sends spoofed headers and body
fields and checks no row lands in the other tenant.

**What happens if someone forgets the tenant filter in a new query?** If it goes through the ORM, the
filter is automatic, nobody has to remember it. If it is raw SQL, RLS still restricts it; the experiment's
buggy endpoints show exactly this.

**Why RS256 and not HS256?** With HS256 everyone who can verify can also sign, so every service would hold
the signing secret. With RS256 only Keycloak has the private key. Allowing both is dangerous: an attacker
can sign an HS256 token using the *public* key as the secret. The validator only accepts asymmetric
algorithms.

**How do you revoke a token?** JWTs are checked locally, so a revoked token stays valid until it expires.
The answers: short lifetimes (5 minutes here), and for high-risk actions token introspection against
Keycloak. Introspection is not implemented here; it is listed under limits.

**What is the leeway for?** Clocks on different machines differ by a few seconds. 30 s of tolerance on
`exp`, `nbf` and `iat` avoids refusing valid tokens because of clock skew.

**Why does the rate limiter fail open?** It protects capacity, not data. If Redis is down, refusing all
traffic would turn a Redis outage into a full outage. Auth and tenancy, the real security boundary, never
fail open. It is a setting (`fail_open=False`).

**Why run the Lua script in Redis instead of GET then SET in Python?** Two replicas could read the same
value and both take the last token. The script runs atomically inside Redis. It also uses Redis's own
clock (`TIME`), so replicas with skewed clocks can't hand out extra tokens.

**Why is the tenant attribute admin-only in Keycloak?** Since Keycloak 24, users can edit their own
profile attributes if the user profile allows it. If `tenant_id` were user-editable, a user could move
themselves into another tenant and the token would be perfectly valid. So the realm's user profile makes
it view/edit for admins only.

**What does the migration do and why does it run as a different user?** It creates the tables, turns on
and forces RLS, writes the policies and creates the application role. It needs owner rights; the running
gateway must *not* have them, otherwise RLS would not bind it. In Kubernetes it is a Helm hook Job that
Argo CD runs as PreSync.

**How would you scale this?** The gateway is stateless (Redis holds the buckets, PostgreSQL the usage), so
add replicas behind the Service (HPA in the chart). Per-tenant buckets keep one noisy tenant from starving
the others. Connection pooling per replica (and PgBouncer in transaction mode works with `SET LOCAL`,
which plain `SET` would break).

**Why a Keycloak service account with a hard-coded tenant?** A tenant's batch job has no user. The
`batch-acme` client gets the `service` role and a `tenant_id` claim fixed on the client, so its tokens look
like any user token of that tenant.

**What would you add next?** Alembic migrations, token introspection for sensitive calls, per-tenant
quotas (monthly token budgets) on top of the rate limit, and Keycloak Organizations as the tenant source
(the validator already reads a one-organisation `organization` claim).

## Where to look in the code

| Question | File |
|---|---|
| How is a token checked? | `src/tenant_guard/auth/tokens.py` |
| How does rotation work? | `src/tenant_guard/auth/jwks.py`, `tests/unit/test_jwks.py` |
| Where is the tenant filter added? | `src/tenant_guard/tenancy/orm.py` (`_add_tenant_criteria`) |
| What exactly is the RLS policy? | `src/tenant_guard/tenancy/rls.py` |
| How is a request wired? | `src/tenant_guard/dependencies.py`, `src/inference_gateway/app.py` |
| How are the results produced? | `scripts/isolation_matrix.py`, `scripts/token_rejection.py`, `scripts/overhead.py` |
| What does Hypothesis test? | `tests/integration/test_isolation_property.py` |
