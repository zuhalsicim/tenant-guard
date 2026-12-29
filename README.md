# tenant-guard

When application-layer SQLAlchemy filters are forgotten on raw SQL or opt-out endpoints in a multi-tenant API, 108 of 252 live cross-tenant attacks read or mutate foreign tenant rows. `tenant-guard` pairs JWKS-cached OIDC token verification and permission RBAC with transaction-scoped PostgreSQL `FORCE ROW LEVEL SECURITY` (`set_config('app.tenant_id', ..., true)`), dropping cross-tenant leaks to 0 / 252 at 0.607 ms p50 overhead, alongside a zero-dependency SQL migration auditor (`pg-rls-audit`).

<p align="left">
  <a href="https://github.com/marketplace/actions/postgres-rls-migration-guard">
    <img src="https://img.shields.io/badge/GitHub%20Marketplace-Postgres%20RLS%20Migration%20Guard-blue?logo=github" alt="GitHub Marketplace" />
  </a>
  <a href="https://github.com/zuhalsicim/tenant-guard/actions/workflows/ci.yml">
    <img src="https://github.com/zuhalsicim/tenant-guard/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/ClickHouse/mcp-clickhouse/pull/275">
    <img src="https://img.shields.io/badge/Upstream_PR-ClickHouse_MCP_OAuth-orange" alt="Upstream MCP OAuth PR" />
  </a>
  <a href="https://colab.research.google.com/github/zuhalsicim/tenant-guard/blob/main/notebooks/quickstart.ipynb">
    <img src="https://colab.research.google.com/assets/colab-badge.svg" alt="Open in Colab" />
  </a>
  <a href="https://codecov.io/gh/zuhalsicim/tenant-guard"><img src="https://codecov.io/gh/zuhalsicim/tenant-guard/graph/badge.svg" alt="Codecov"></a>
  <a href="https://codespaces.new/zuhalsicim/tenant-guard"><img src="https://img.shields.io/badge/Open_in-GitHub_Codespaces-black?logo=github" alt="Open in GitHub Codespaces"></a>
</p>

**Quick links:** [Project Page & Proof](https://zuhalsicimkaradavut.com/projects/tenant-guard/) · [Architecture](ARCHITECTURE.md) · [Plain-Language Explainer](EXPLAINER.md) · [Design Decisions](DECISIONS.md) · [Upstream MCP OAuth PR (ClickHouse #275)](https://github.com/ClickHouse/mcp-clickhouse/pull/275) · [Author](https://zuhalsicimkaradavut.com)

```bash
pip install "git+https://github.com/zuhalsicim/tenant-guard.git"
pg-rls-audit --demo                         # stdlib-only PostgreSQL RLS migration auditor
python examples/audit_migration.py          # programmatic DDL generation + RLS audit check
```

![tenant-guard: 252 Live Cross-Tenant Attacks and Keycloak OIDC Verification](assets/rls_adversary_chart.png)

## What it is for

- **Multi-tenant B2B APIs on FastAPI and PostgreSQL:** Enforce tenant scoping in both SQLAlchemy 2 async sessions (`do_orm_execute` + `before_flush`) and PostgreSQL `FORCE ROW LEVEL SECURITY` so raw `text()` queries, background jobs, and future endpoints cannot read or overwrite another customer's rows.
- **Regulated healthcare and clinical gateways:** Derive `tenant_id` strictly from signed OIDC access tokens (Keycloak or any OIDC issuer, with optional RFC 7662 revocation introspection) rather than trusting client-supplied `X-Tenant-ID` headers.
- **Internal AI and LLM inference gateways:** Meter prompt and completion tokens per tenant in PostgreSQL, enforce shared per-tenant Redis Lua token-bucket rate limits across replicas without holding database sessions open during SSE streaming, and keep unauthenticated `/metrics` scrapes aggregate-only.
- **CI database migration gates:** Run `pg-rls-audit` or the composite GitHub Action (`zuhalsicim/tenant-guard@v1`) on Alembic, Flyway, or raw SQL directories before deployment to reject tables missing `ENABLE` or `FORCE ROW LEVEL SECURITY`, write policies missing `WITH CHECK`, unlocked `SECURITY DEFINER` routines, and `BYPASSRLS` or `SUPERUSER` role grants.

## How it compares to existing tools

| Capability | `tenant-guard` | ORM `WHERE tenant_id =` filter alone | PostgreSQL RLS alone | SQL syntax linters (`SQLFluff`, `Squawk`) |
|---|---|---|---|---|
| Blocks raw SQL and ORM filter opt-outs at runtime | Yes (`0 / 252` leaks) | No (`108 / 252` leaks on buggy routes) | Yes (when `FORCE RLS` + non-owner role are set) | No (static linter only) |
| Transaction-local pool binding (`set_config(..., true)`, PgBouncer-safe) | Built into `TenantSession` | Not applicable | Manual per-transaction SQL wiring | Not applicable |
| OIDC JWKS key rotation, asymmetric-only JWT verification, and RBAC | Built in (`JWKSCache`, `TokenValidator`, `require`) | Separate auth stack required | Separate auth stack required | Not applicable |
| Explicit `CrossTenantWriteError` and fast SQLite unit-test mode | Yes (via ORM flush guard) | Partial (no database safety net) | No (silent 0-row filter; requires Postgres) | Not applicable |
| Stateful multi-file RLS migration audit (`rls01`..`rls05`) | Built in (`pg-rls-audit` + GitHub Action, stdlib-only) | None | None | Style and lock checks; no multi-file RLS policy replay |

## Drop into your codebase in 3 lines

**FastAPI runtime guard (OIDC + RBAC + dual ORM/RLS session):**

```python
install(
    app,
    TenantGuard(
        validator, RolePermissions({"viewer": ["projects:read"]}), sessionmaker=tenant_sessionmaker(engine)
    ),
)


@app.get("/projects", dependencies=[Depends(require("projects:read"))])
async def list_projects(db: TenantDB):
    return (await db.scalars(select(Project))).all()
```

**GitHub Actions CI migration gate (zero Python dependencies):**

```yaml
- uses: zuhalsicim/tenant-guard@v1
  with: { path: db/migrations, rules: all, fail-on-finding: "true" }
```

**Companion `v1.2.0` verification suites:** [`vericore`](https://github.com/zuhalsicim/vericore) (formal verification and exact arithmetic kernels) · [`invaria`](https://github.com/zuhalsicim/invaria) (deterministic invariant and protocol gates) · [`physdeck`](https://github.com/zuhalsicim/physdeck) (numerical stability and physical conservation diagnostics).

## Architecture and scope

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full Mermaid data-flow diagram, `import-linter` module boundaries, and extension guide, [EXPLAINER.md](EXPLAINER.md) for a plain-language walkthrough, and [DECISIONS.md](DECISIONS.md) for the trade-offs behind every dependency and threshold. Every figure in [`results/`](results/) is generated by the [CI run](https://github.com/zuhalsicim/tenant-guard/actions/runs/46091987569) against live PostgreSQL 17, Redis 7, and Keycloak 26.8.1 and signed with Sigstore on `main`. See [Limits](#limits) below for current scope boundaries (single tenant per token, Alembic bring-your-own migration runner, word-based fake upstream counter).

## Results

Every figure below is generated from `results/*.json` by `scripts/results_report.py`, and CI fails if this
section and the files disagree. The JSON files are written by the scripts in `scripts/`.

<!-- results:start -->
<!-- generated by scripts/results_report.py from results/*.json -->

### 1. Tenant isolation

3 tenants x 3 roles (viewer, member, admin), 2 usage records per tenant. Every tenant attacks every other tenant's records through the real API (list, summary, get, patch, delete, a chat completion with a spoofed `X-Tenant-ID`) and through deliberately buggy endpoints that forget the tenant filter (raw SQL select/update/delete/insert, and an ORM query that opts out of the filter). A success is any foreign row returned, changed, deleted or created.

| Configuration | Cross-tenant reads that succeeded | Cross-tenant writes that succeeded | Own-tenant controls as expected |
|---|---|---|---|
| app filter + RLS (shipped) | 0 / 72 | 0 / 180 | 45 / 45 |
| RLS only | 0 / 72 | 0 / 180 | 45 / 45 |
| app filter only | 18 / 72 | 90 / 180 | 45 / 45 |
| neither (harness check) | 72 / 72 | 126 / 180 | 45 / 45 |

With the app filter alone, 108 of 108 successes came through the buggy endpoints; with RLS on, 0 got through. PostgreSQL 17.12 (Debian 17.12-1.pgdg13+1), application role `tg_app` (superuser: false, bypassrls: false). Source: [`results/isolation_matrix.json`](results/isolation_matrix.json), [CI run](https://github.com/zuhalsicim/tenant-guard/actions/runs/46091987569).

### 2. Token rejection

Each token is sent to `GET /v1/models` (needs a valid token and the `models:read` permission).

**Real Keycloak tokens, real key rotation** (Keycloak 26.8.1 at http://localhost:8080): 13 of 13 bad tokens rejected, 0 accepted; 5 of 5 good tokens accepted. Source: [`results/token_rejection_keycloak.json`](results/token_rejection_keycloak.json), [CI run](https://github.com/zuhalsicim/tenant-guard/actions/runs/46091987569).

| Case | Expected | HTTP | Reason |
|---|---|---|---|
| valid user token, viewer (control) | accept | 200 |  |
| valid user token, member (control) | accept | 200 |  |
| client-credentials token of a tenant service (control) | accept | 200 |  |
| wrong audience (token for another API) | reject | 401 | bad_audience |
| wrong issuer (token from another realm) | reject | 401 | unknown_key |
| unknown key id (re-signed with a key not in the JWKS) | reject | 401 | unknown_key |
| tampered signature | reject | 401 | bad_signature |
| tampered payload (tenant switched) | reject | 401 | bad_signature |
| alg=none | reject | 401 | unsupported_algorithm |
| HS256 signed with the realm's public key | reject | 401 | unsupported_algorithm |
| ID token used as access token | reject | 401 | bad_audience |
| user without tenant attribute | reject | 401 | missing_tenant |
| valid token, user without role | reject | 403 | insufficient_permission |
| no token | reject | 401 | missing_token |
| expired (2 s lifetime, checked after expiry + 5 s leeway) | reject | 401 | expired |
| rotation: token signed with the new key (control) | accept | 200 |  |
| rotation: old key passive, still published (control) | accept | 200 |  |
| rotation: old key deleted, cache expired | reject | 401 | unknown_key |

**Forged and edge-case tokens from an in-process issuer** (in-process LocalIssuer (RS256, 2048-bit keys)): 19 of 19 bad tokens rejected, 0 accepted; 3 of 3 good tokens accepted. Source: [`results/token_rejection_local.json`](results/token_rejection_local.json), [CI run](https://github.com/zuhalsicim/tenant-guard/actions/runs/46091987569).

| Case | Expected | HTTP | Reason |
|---|---|---|---|
| valid token (control) | accept | 200 |  |
| expired 5 minutes ago | reject | 401 | expired |
| not valid before +10 minutes (nbf) | reject | 401 | not_yet_valid |
| issued 10 minutes in the future (iat) | reject | 401 | not_yet_valid |
| wrong audience | reject | 401 | bad_audience |
| wrong issuer | reject | 401 | bad_issuer |
| unknown key id | reject | 401 | unknown_key |
| known key id, signed by another key | reject | 401 | bad_signature |
| tampered signature | reject | 401 | bad_signature |
| tampered payload (tenant switched) | reject | 401 | bad_signature |
| alg=none | reject | 401 | unsupported_algorithm |
| HS256 signed with the RSA public key | reject | 401 | unsupported_algorithm |
| no exp claim | reject | 401 | missing_claim |
| no tenant claim | reject | 401 | missing_tenant |
| malformed tenant claim | reject | 401 | missing_tenant |
| ID token used as access token (typ=ID) | reject | 401 | bad_token_type |
| valid token, missing role | reject | 403 | insufficient_permission |
| no token | reject | 401 | missing_token |
| garbage | reject | 401 | malformed |
| rotation: token signed with the new key (control) | accept | 200 |  |
| rotation: old key still published (control) | accept | 200 |  |
| rotation: old key retired, cache refreshed | reject | 401 | unknown_key |

### 3. Overhead

| Measurement | p50 | p95 | n |
|---|---|---|---|
| Token validation, warm JWKS cache | 0.121 ms | 0.228 ms | 3000 |
| Token validation, cold cache (JWKS fetched each time) | 3.211 ms | 6.413 ms | 300 |
| DB transaction without tenant | 0.723 ms | 0.851 ms | 3000 |
| DB transaction with tenant (`set_config` added) | 0.969 ms | 1.156 ms | 3000 |
| Open endpoint, one query | 1.117 ms | 1.325 ms | 3000 |
| Guarded endpoint, same query (token + permission + tenant) | 1.724 ms | 2.094 ms | 3000 |

Tenant setup adds 0.246 ms at p50 and 0.305 ms at p95; the whole guard (token, permission, tenant) adds 0.607 ms at p50 and 0.769 ms at p95. These are differences between the percentiles of two series timed in strict alternation (A B, B A, ...), so noise hits both alike.

Cold-cache JWKS source: Keycloak JWKS endpoint. In-process ASGI calls, RS256, 2048-bit key, Python 3.12.16, 2 CPUs, PostgreSQL 17.12 (Debian 17.12-1.pgdg13+1). Source: [`results/overhead.json`](results/overhead.json), [CI run](https://github.com/zuhalsicim/tenant-guard/actions/runs/46091987569).

<!-- results:end -->

## How a request goes through

```
client ──Bearer token──▶ gateway
  1. authenticate   header kid -> JWKS cache (refresh once on unknown kid, rate-limited)
                    verify RS256 signature, iss, aud, exp, nbf, iat, typ=Bearer, tenant_id claim
  2. require(perm)  roles from resource_access.inference-gateway.roles -> permissions -> 403 if missing
  3. rate_limit     Redis token bucket "tg:rl:<tenant>" -> 429 + Retry-After if empty
  4. tenant_db      session bound to the token's tenant:
                      ORM filter: WHERE tenant_id = :tenant on every SELECT/UPDATE/DELETE
                      flush guard: new rows stamped, foreign rows refused
                      BEGIN; SELECT set_config('app.tenant_id', :tenant, true)  -> RLS policies
  5. upstream       POST /v1/chat/completions with the gateway's own client-credentials token,
                    X-Tenant-ID taken from the token (never from the client)
  6. meter          INSERT usage_records (tenant_id from the session), Prometheus counters
```

## Use the library

```python
from typing import Annotated
from fastapi import Depends, FastAPI
from sqlalchemy import select
from tenant_guard import (
    JWKSCache,
    Principal,
    RolePermissions,
    TenantDB,
    TenantGuard,
    TokenPolicy,
    TokenValidator,
    install,
    require,
    tenant_sessionmaker,
)

issuer = "https://keycloak.example.com/realms/acme-cloud"
validator = TokenValidator(
    TokenPolicy(issuer=issuer, audience="my-api", role_clients=("my-api",), token_type="Bearer"),
    JWKSCache(issuer + "/protocol/openid-connect/certs"),
)
app = FastAPI()
install(
    app,
    TenantGuard(
        validator, RolePermissions({"viewer": ["projects:read"]}), sessionmaker=tenant_sessionmaker(engine)
    ),
)


@app.get("/projects")
async def projects(_: Annotated[Principal, Depends(require("projects:read"))], db: TenantDB):
    return (await db.scalars(select(Project))).all()  # only the caller's tenant, twice over
```

Models opt in with the `TenantScoped` mixin; `enable_rls_ddl("projects")` returns the `ENABLE` / `FORCE ROW
LEVEL SECURITY` / `CREATE POLICY` statements, and `app_role_ddl(...)` an application role without
`SUPERUSER` or `BYPASSRLS`.

## Postgres RLS Migration Guard

`tenant-guard` also ships a standalone, stdlib-only SQL migration auditor (`pg-rls-audit`) and GitHub Action (`action.yml`) that checks PostgreSQL migration files before they reach production.

| Rule | What it checks |
|---|---|
| `rls01` | Application tables created without `ENABLE ROW LEVEL SECURITY`, or explicit `DISABLE ROW LEVEL SECURITY` |
| `rls02` | Tables missing `FORCE ROW LEVEL SECURITY`, or explicit `NO FORCE ROW LEVEL SECURITY` (otherwise table owners bypass policies) |
| `rls03` | Write-capable `CREATE POLICY` (`FOR ALL`, `FOR INSERT`, `FOR UPDATE`, or omitted `FOR`) missing `WITH CHECK (...)` |
| `rls04` | `SECURITY DEFINER` functions or procedures missing a `SET search_path` clause |
| `rls05` | `CREATE` or `ALTER ROLE` / `USER` statements granting `BYPASSRLS` or `SUPERUSER` |

Run it from the command line:

```bash
pg-rls-audit --path migrations/
pg-rls-audit --demo
python3 -I src/tenant_guard/rls_migration_audit.py --path migrations/ --rules rls01,rls02,rls03
```

Use it in GitHub Actions without installing any Python packages:

```yaml
- name: Audit PostgreSQL RLS migrations
  uses: zuhalsicim/tenant-guard@v1
  with:
    path: db/migrations
    rules: all
    fail-on-finding: "true"
```

## Layout

<details>
<summary>Expand repository layout</summary>

| Path | What |
|---|---|
| `src/tenant_guard/auth/` | `JWKSCache`, `TokenValidator`, `TokenIntrospector`, `ClientCredentials` (httpx auth flow) |
| `src/tenant_guard/rbac.py` | role -> permission mapping |
| `src/tenant_guard/tenancy/` | `TenantScoped`, the session events (filter, flush guard, `SET LOCAL`), RLS DDL |
| `src/tenant_guard/ratelimit.py` | Redis token bucket |
| `src/tenant_guard/dependencies.py` | FastAPI dependencies and error responses (RFC 6750 challenges) |
| `src/tenant_guard/rls_audit/` | modular stdlib-only PostgreSQL RLS migration auditor (`models`, `parser`, `rules`, `reporter`, `cli`) |
| `src/tenant_guard/rls_migration_audit.py` | backwards-compatible shim and isolated `python -I -S` runner (`pg-rls-audit`) |
| `examples/audit_migration.py` | runnable programmatic DDL generation and migration audit example |
| `action.yml` | composite GitHub Action for Postgres RLS Migration Guard |
| `src/tenant_guard/testing.py` | in-process OIDC issuer for tests (JWKS, token endpoint, introspection, rotation) |
| `src/inference_gateway/` | the example gateway, fake upstream, migrations, metrics, tracing |
| `keycloak/` | realm imports (users in two tenants, service accounts, short-lived and wrong-audience clients) |
| `scripts/` | the three experiments, the README report checker, and `check_spdx.py` |
| `deploy/` | Helm chart, Argo CD Application, kind smoke test |

</details>

## Run it

Unit tests need nothing but Python 3.12:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && mypy && pytest
```

Integration tests and the experiments need PostgreSQL, Redis and Keycloak. CI starts them like this:

```bash
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=tenant_guard postgres:17
docker run -d -p 6379:6379 redis:7
docker run -d -p 8080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -v "$PWD/keycloak:/opt/keycloak/data/import:ro" quay.io/keycloak/keycloak:26.8.1 start-dev --import-realm

export TG_PG_OWNER_URL=postgresql+asyncpg://postgres:postgres@localhost:5432/tenant_guard
export TG_REDIS_URL=redis://localhost:6379/0 TG_KEYCLOAK_URL=http://localhost:8080
pytest -m integration
python -m scripts.isolation_matrix
python -m scripts.token_rejection local && python -m scripts.token_rejection keycloak
python -m scripts.overhead
python -m scripts.results_report --write
```

Keycloak also runs without Docker from its release zip (`bin/kc.bat start-dev --import-realm` with JDK 21,
realm files copied to `data/import/`).

Deploy:

```bash
helm install inference-gateway deploy/helm/inference-gateway -f my-values.yaml
kubectl apply -f deploy/argocd/application-staging.yaml   # or let Argo CD own it (GitOps)
```

The chart reads secrets it does not create (`inference-gateway-db`, `-db-owner`, `-redis`, `-upstream`);
`deploy/kind/smoke.sh` shows the full set.

## Decisions worth knowing

<details>
<summary>Expand security and isolation design notes (9 decisions)</summary>

- **Two isolation layers.** The ORM filter gives clean results and errors; RLS catches the query nobody
  thought of: raw SQL, a query that opted out, a new code path. The experiment above turns each layer off
  in turn.
- **`set_config(..., true)` instead of `SET`.** Transaction-scoped, so a pooled connection never carries one
  tenant's id into the next request, and it takes bind parameters (`SET` does not).
- **`FORCE ROW LEVEL SECURITY` and a plain application role.** Table owners skip RLS unless it is forced;
  superusers and `BYPASSRLS` roles always skip it. The migration creates the role; a test checks it.
- **Fail closed.** No tenant in the session means an error in the app and zero rows in PostgreSQL
  (`NULLIF(current_setting('app.tenant_id', true), '')`).
- **Tenant from the token only.** Headers and body fields are ignored for tenancy. In Keycloak the
  `tenant_id` user attribute is admin-only; if users could edit it, they could move tenants.
- **Asymmetric algorithms only.** `alg=none` and HS256-with-the-public-key are refused before any key is
  used.
- **JWKS refresh is rate-limited.** An unknown `kid` triggers at most one refresh per 10 s, so random kids
  cannot flood Keycloak; a short Keycloak outage is bridged by the cached keys for up to an hour.
- **No tenant labels on `/metrics`.** The Prometheus endpoint is unauthenticated for cluster scraping, so
  `gateway_tokens_total` aggregates by model and kind only. Per-tenant token totals are served only from
  PostgreSQL `usage_records` behind authentication, RBAC, and row-level security.
- **Rate limiter fails open.** It protects capacity, not data; auth and tenancy are the security boundary.

</details>

## Limits

- Migrations are `create_all` plus idempotent DDL; a real service would use Alembic.
- The unit tests do not install the Helm chart on a cluster. They check that the migration's RLS statements force the policy for an ordinary `NOBYPASSRLS` role, and that the committed 252-attempt matrix is 0 only when RLS is on (108 successes with the application filter alone, all on the buggy routes). CI schema-checks the chart separately.
- One tenant per token. Users in several Keycloak organisations would need an explicit tenant selection
  step, checked against the token.
- Revoked access tokens are rejected by RFC 7662 introspection when `GATEWAY_OIDC_INTROSPECTION_URL` is set. For an authenticated provider such as Keycloak, also set `GATEWAY_OIDC_INTROSPECTION_CLIENT_ID` and `GATEWAY_OIDC_INTROSPECTION_CLIENT_SECRET` (HTTP Basic auth); unit tests omit credentials when pointing at the unauthenticated in-process test double. Access tokens should stay short-lived.
- The fake upstream counts words, not model tokens.

## Related work

For formal SQL semantics and optimizer verification in Lean 4, see [`sql-rewrite-scorecard`](https://github.com/zuhalsicim/sql-rewrite-scorecard) (Zenodo DOI [10.5281/zenodo.24952532](https://doi.org/10.5281/zenodo.24952532)) and [zuhalsicimkaradavut.com](https://zuhalsicimkaradavut.com).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Related Verification & Scientific Computing Suites

- **Companion `v1.2.0` Flagship Suites:** [vericore](https://github.com/zuhalsicim/vericore) · [invaria](https://github.com/zuhalsicim/invaria) · [physdeck](https://github.com/zuhalsicim/physdeck)
- **Formal Verification (Lean 4 & Safe Rust):** [prob-consistency-guard](https://github.com/zuhalsicim/prob-consistency-guard) · [sql-rewrite-scorecard](https://github.com/zuhalsicim/sql-rewrite-scorecard) ([Interactive SQL 3VL Lab](https://zuhalsicimkaradavut.com/sql-null/)) · [clawvm-lean4-audit](https://github.com/zuhalsicim/clawvm-lean4-audit) · [when-tests-pass](https://github.com/zuhalsicim/when-tests-pass) ([Interactive WASM Mysteries](https://zuhalsicimkaradavut.com/when-tests-pass/)) · [Scientia Finita](https://scientia-finita.github.io)
- **Numerical Reliability & Physics Simulation:** [tunnel-taught](https://github.com/zuhalsicim/tunnel-taught) ([WebGPU Wind Tunnel](https://zuhalsicimkaradavut.com/tunnel-taught/)) · [sciml-precision-audit](https://github.com/zuhalsicim/sciml-precision-audit) · [mixed-precision-stencils](https://github.com/zuhalsicim/mixed-precision-stencils) ([Float32 Microscope](https://zuhalsicimkaradavut.com/float32/)) · [cooling-surrogate](https://github.com/zuhalsicim/cooling-surrogate) · [dynamics-release-gate](https://github.com/zuhalsicim/dynamics-release-gate)
- **Inverse Problems, CompBio & Scientific Imaging:** [differentiable-optics](https://github.com/zuhalsicim/differentiable-optics) · [sparse-tomography-lab](https://github.com/zuhalsicim/sparse-tomography-lab) · [inverse-uq-bench](https://github.com/zuhalsicim/inverse-uq-bench) · [geo-med-vision](https://github.com/zuhalsicim/geo-med-vision) · [esm2-precision-audit](https://github.com/zuhalsicim/esm2-precision-audit)
- **Database Security & Production Verification Gates:** [tenant-guard](https://github.com/zuhalsicim/tenant-guard) · [sim-tools-mcp](https://github.com/zuhalsicim/sim-tools-mcp) · [release-gate](https://github.com/zuhalsicim/release-gate) · [resumable-eval](https://github.com/zuhalsicim/resumable-eval) · [how-many-questions](https://github.com/zuhalsicim/how-many-questions)
