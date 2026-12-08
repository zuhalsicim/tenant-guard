# Decisions

Each entry: what was chosen, why, and what was rejected.

## Architecture and Isolation

### Two independent tenant-isolation layers (`tenant_guard.tenancy`)

Every tenant-scoped table is guarded simultaneously in SQLAlchemy (`do_orm_execute` + `before_flush` on `TenantSession`) and in PostgreSQL (`ENABLE` + `FORCE ROW LEVEL SECURITY` with identical `USING` and `WITH CHECK` predicates, accessed via a `NOSUPERUSER NOBYPASSRLS` application role). The ORM layer provides deterministic `CrossTenantWriteError` / `TenantContextError` exceptions and works on SQLite in fast unit tests; PostgreSQL RLS catches raw `text()` SQL, accidental `SKIP_FILTER_OPTION` opt-outs, and Core DML bypasses. Rejected: application-only `WHERE tenant_id = ...` conventions (one forgotten filter leaks every tenant) and schema-per-tenant migrations (linear migration overhead with tenant count).

### Transaction-local `set_config` and `NULLIF(..., '')` fail-closed pooling

At `after_begin`, `TenantSession` executes `SELECT set_config('app.tenant_id', :tenant, true)`. Passing `is_local = true` binds the setting strictly to the current PostgreSQL transaction so returning a connection to SQLAlchemy's pool or PgBouncer transaction-pooling mode automatically resets it. Because PostgreSQL returns `''` (empty string) rather than `NULL` after a custom GUC has been set and reset on a backend, the RLS policy wraps `current_setting('app.tenant_id', true)` in `NULLIF(..., '')`: `tenant_id = NULL` evaluates to `UNKNOWN`, so an unbound `system_session` sees zero rows instead of matching an empty string. Rejected: session-level `SET app.tenant_id`, which leaks across pooled requests if `RESET` is skipped on error.

### JWKS key rotation with refresh cooldown and fail-closed `503`

`JWKSCache` caches the identity provider's signing keys for `ttl` seconds, refreshes immediately when a token presents an unknown `kid` (so Keycloak key rotation succeeds without downtime), and enforces `min_refresh_interval` under an `asyncio.Lock` so a flood of forged random `kid` headers cannot turn the gateway into an amplification proxy against Keycloak. When the IdP is unreachable and no valid key is cached, `TokenValidator` raises `IdentityProviderUnavailable`, mapped to `503 Service Unavailable` with `Retry-After: 5` rather than `401`. Rejected: per-request JWKS fetches and unthrottled refresh-on-miss.

### Permission before rate limit, and zero DB sessions held during upstream inference

On `POST /v1/chat/completions`, FastAPI resolves `require("inference:invoke")` before `rate_limit()` so callers lacking permission receive `403` without draining their tenant's Redis Lua token bucket. The handler does not inject `TenantDB` across the upstream HTTP call or SSE stream: it opens a short-lived `tenant_session` only after `upstream.complete()` returns, or inside a 5-second shielded `anyio.move_on_after(5.0)` finalizer when `relay()` closes (even on client disconnect), preventing slow LLM generations from exhausting the PostgreSQL connection pool. Rejected: holding a request-scoped `AsyncSession` open for the duration of token streaming.

### Aggregate-only Prometheus token counters (no `tenant` label on `/metrics`)

`GET /metrics` is an unauthenticated scrape endpoint wired into Kubernetes pod annotations and the chart's optional `ServiceMonitor`. Because it runs outside OIDC authentication and PostgreSQL row-level security, `gateway_tokens_total` carries only `model` and `kind` labels and never a `tenant` label. Per-tenant token totals remain confined to `usage_records` behind `TenantDB` and RLS. Rejected: keeping `tenant` as a Prometheus label on `/metrics`, which exposed every tenant's metered token totals without authentication.

## Checks and CI

### pre-commit runs the checks

One file, `.pre-commit-config.yaml`, lists every check with a pinned version. The same hooks run locally before each commit and in CI on every push (job `pre-commit` in `.github/workflows/ci.yml`), so a check cannot pass in one place and fail in the other. Rejected: a Makefile or a script, which runs only when someone remembers it, and pre-commit.ci, which needs a GitHub App with write access to the repository.

### Basic file checks (pre-commit-hooks)

`check-yaml` and `check-toml` stop config files that would not parse, `check-merge-conflict` stops leftover conflict markers, `check-added-large-files` stops a file over 500 kB from being committed by accident, and two fixers remove trailing spaces and add the final newline, so diffs show only real changes. No hook touches `results/`: those files are written by code and must stay byte for byte as it wrote them. `check-yaml` accepts several documents per file (the Kubernetes manifests) and skips the Helm templates, which are Go templates; `helm lint` checks those in CI.

### ruff check and ruff format

One fast tool for lint, import order and formatting. It used to run as steps of the `lint` job; that job is now the `pre-commit` job and runs it with the same rules. Rejected: flake8, isort and black, three tools for what ruff does alone.

### mypy --strict as a hook

The code was already clean under `mypy --strict`; the hook keeps it so before every commit. It runs the mypy of the project's own environment (`pip install -e ".[dev]"`), so it sees the same packages as the tests and no dependency is listed twice. Rejected: the mirrors-mypy hook, which would need every dependency repeated in `.pre-commit-config.yaml`.

### typos

Finds misspelled words in code, comments and the README. It knows a list of common misspellings and flags nothing else, so most names and units pass. It only reports: a German word or a name that looks like a misspelling would otherwise be "corrected" in place. Rejected: codespell, which does the same with a longer list of exceptions to keep.

### actionlint

Checks the workflow files before they are pushed: syntax, `${{ }}` expressions, the inputs of known actions, and every `run:` script through ShellCheck where ShellCheck is installed (as on GitHub's runners). Rejected: finding these errors only when a run fails.

### zizmor

Security checks for the workflows: actions not pinned to a commit, the checkout token left in the workspace, permissions wider than needed, values from outside pasted into shell commands. Rejected: reviewing workflows by eye only; zizmor knows the attacks that have hit real projects and runs on every change.

### gitleaks

Stops a commit that contains a key, a token or a password. Before a commit it reads what is staged; in CI, where nothing is staged, the step "No secret in any commit" reads the whole history (hence `fetch-depth: 0`). GitHub's secret scanning and push protection are on as well, but they act only when a commit reaches GitHub; gitleaks stops it before it leaves the machine. Rejected: the gitleaks GitHub Action, a second copy of the same tool with a version of its own to keep up to date.

### hadolint

Checks the Dockerfile: base images without a tag, a container that runs as root, shell-form commands, and the shell in `RUN` lines through ShellCheck. It comes from `hadolint-py`, which ships the hadolint binary as a Python package. Rejected: hadolint's own hook, which needs Docker or a system install.

### shellcheck

Checks `deploy/kind/smoke.sh`: unquoted variables, commands whose failure is ignored, bashisms. It comes from `shellcheck-py`, the ShellCheck binary as a Python package, so no system install is needed. Rejected: no check, for a script that deploys and tests the cluster in CI.

### Coverage in the run summary

The tests run under coverage.py (`coverage run -m pytest`, with branch coverage), and `coverage report --format=markdown` writes the table into the run summary, so every run shows what the tests reach. Coverage counts the packages `tenant_guard` and `inference_gateway` in the unit tests; the integration tests are not counted. The floor `fail_under = 80` in `pyproject.toml` fails the run when coverage drops: 85.2 % on 29 Nov 2026, rounded down to the multiple of 5 at least one point below, so that a small difference between Linux and Windows runs cannot fail it. Rejected: Codecov, a third-party app with a token; coverage comments on pull requests, which need a bot with write access; pytest-cov, a plugin for what one more command does.

### pip-audit

`.github/workflows/pip-audit.yml` installs the packages the way CI installs them for the tests and checks every installed package, the dependencies of the dependencies included, against the Python advisory database: on pull requests, on pushes to `main` and every Monday, because new advisories appear without any change here. Packages it cannot check are listed as skipped: the project itself, installed in editable mode. Rejected: Dependabot alerts alone, which see only the packages named in the requirement files, and `pypa/gh-action-pip-audit`, a wrapper around the same tool whose last release is from August 2024.

### Signed result files (actions/attest)

The integration job signs the result files it writes (`results/*.json`) with `actions/attest`: a Sigstore signature stored on the repository. It does so on `main` only, where the runs the README cites come from. For a committed copy with the same bytes, `gh attestation verify results/isolation_matrix.json --repo zuhalsicim/tenant-guard` shows the workflow, commit and run that wrote it. Runs before 29 Nov 2026 are not signed. Rejected: SHA-256 sums in the README, which show that a file is unchanged but not where it came from.

### Actions pinned to commit SHAs

A tag such as `v7` can be moved to other code; a commit SHA cannot. The version stays as a comment, and Dependabot updates both. Every checkout sets `persist-credentials: false`, because no job pushes, and the token of every job may only read the repository (`contents: read`); only the CodeQL job may also write its findings (`security-events: write`), and the job that signs the result files may request a signing certificate (`id-token: write`) and store the signatures (`attestations: write`). Rejected: tags, which trust the action's owner and everyone who can push to it.

### Dependabot

Once a week, one grouped pull request per ecosystem: GitHub Actions, the pre-commit hooks and pip (`pyproject.toml`). A release is proposed only when it is seven days old, so a broken or hijacked release is usually withdrawn before it gets here. Its pull requests are never merged automatically: the README figures come from one integration run, linked there, and a bump that could change them needs a new run of that job first. Rejected: Renovate, which needs an app, and updating by hand, which does not happen.

### CodeQL

GitHub's code scanning for the Python code: injection, path traversal, unsafe deserialisation, weak cryptography. It runs on pushes to `main` and on pull requests, and its findings appear under Security > Code scanning. Rejected: Bandit, which looks at one statement at a time, while CodeQL follows a value from where it enters to where it is used.

### CONTRIBUTING.md

The contributor guide (setup, checks, layout, rules for every change) is `CONTRIBUTING.md`, the file GitHub links when someone opens an issue or a pull request. Rejected: rules spread over the README, where nobody looks for them before a change.
