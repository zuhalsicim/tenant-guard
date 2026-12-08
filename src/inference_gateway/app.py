# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Zuhal Karadavut

"""An OpenAI-compatible inference gateway built on tenant_guard.

Every request: verify the Keycloak token -> check the permission -> take a token from
the tenant's rate-limit bucket -> forward to the upstream with a service token ->
meter the tokens into PostgreSQL under the caller's tenant.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated, Any

import anyio
import httpx
from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from inference_gateway.fake_upstream import count_tokens
from inference_gateway.metrics import Metrics, MetricsMiddleware
from inference_gateway.models import UsageRecord
from inference_gateway.schemas import (
    ChatCompletionRequest,
    ModelCard,
    ModelList,
    Usage,
    UsageList,
    UsageOut,
    UsagePatch,
    UsageSummary,
    UsageSummaryRow,
)
from inference_gateway.settings import Settings
from inference_gateway.tracing import setup_tracing, tag_current_span
from inference_gateway.upstream import Upstream, UpstreamError
from tenant_guard import (
    AuthenticationError,
    BucketConfig,
    ClientCredentials,
    CurrentPrincipal,
    JWKSCache,
    Principal,
    RejectReason,
    RolePermissions,
    TenantDB,
    TenantGuard,
    TokenBucketLimiter,
    TokenPolicy,
    TokenValidator,
    install,
    rate_limit,
    require,
    system_session,
    tenant_session,
    tenant_sessionmaker,
)
from tenant_guard.dependencies import get_guard

log = logging.getLogger("inference_gateway")

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "viewer": ["models:read", "usage:read"],
    "member": ["models:read", "usage:read", "inference:invoke", "usage:annotate"],
    "admin": ["models:read", "usage:read", "inference:invoke", "usage:annotate", "usage:delete"],
    # client-credentials service accounts of a tenant (batch jobs, other services)
    "service": ["models:read", "inference:invoke"],
}


@dataclass
class Gateway:
    settings: Settings
    engine: AsyncEngine
    sessionmaker: async_sessionmaker[AsyncSession]
    upstream: Upstream
    metrics: Metrics
    redis: Redis | None
    upstream_auth: ClientCredentials | None
    jwks: JWKSCache


def gateway(request: Request) -> Gateway:
    state: Gateway = request.app.state.gateway
    return state


GatewayDep = Annotated[Gateway, Depends(gateway)]


def openai_error(status: int, message: str, code: str, kind: str = "invalid_request_error") -> JSONResponse:
    return JSONResponse({"error": {"message": message, "type": kind, "code": code, "param": None}}, status)


async def traced(principal: Annotated[Principal, Depends(require())]) -> Principal:
    tag_current_span(principal.tenant_id, principal.subject, principal.client_id)
    return principal


router = APIRouter()


@router.get("/healthz", include_in_schema=False)
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/readyz", include_in_schema=False)
async def readyz(gw: GatewayDep) -> Response:
    checks: dict[str, str] = {}
    try:
        async with system_session(gw.sessionmaker) as session:
            await session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        checks["database"] = type(exc).__name__
    if gw.redis is not None:
        try:
            await gw.redis.ping()
            checks["redis"] = "ok"
        except Exception as exc:
            checks["redis"] = type(exc).__name__
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if ok else "unavailable", "checks": checks}, 200 if ok else 503)


@router.get("/metrics", include_in_schema=False)
async def metrics(gw: GatewayDep) -> Response:
    return Response(generate_latest(gw.metrics.registry), media_type=CONTENT_TYPE_LATEST)


@router.get("/v1/models", dependencies=[Depends(traced)])
async def list_models(gw: GatewayDep, _: Annotated[Principal, Depends(require("models:read"))]) -> ModelList:
    return ModelList(data=[ModelCard(id=m) for m in gw.settings.models])


def _meter(
    gw: Gateway,
    principal: Principal,
    model: str,
    usage: Usage,
    request_id: str,
    *,
    streamed: bool,
    estimated: bool,
) -> UsageRecord:
    gw.metrics.tokens.labels(model, "prompt").inc(usage.prompt_tokens)
    gw.metrics.tokens.labels(model, "completion").inc(usage.completion_tokens)
    return UsageRecord(
        request_id=request_id,
        subject=principal.subject,
        client_id=principal.client_id,
        model=model,
        prompt_tokens=usage.prompt_tokens,
        completion_tokens=usage.completion_tokens,
        total_tokens=usage.total_tokens,
        streamed=streamed,
        estimated=estimated,
    )


# Permission first, then the rate limit: a caller without the permission gets 403 and
# does not spend the tenant's budget.
@router.post(
    "/v1/chat/completions",
    dependencies=[Depends(traced), Depends(require("inference:invoke")), Depends(rate_limit())],
)
async def chat_completions(
    request: Request,
    body: ChatCompletionRequest,
    gw: GatewayDep,
    principal: CurrentPrincipal,
) -> Response:
    if principal.tenant_id is None:
        raise AuthenticationError(RejectReason.MISSING_TENANT, "this endpoint needs a tenant")
    if body.model not in gw.settings.models:
        return openai_error(404, f"model {body.model!r} does not exist", "model_not_found")
    request_id = f"req-{uuid.uuid4().hex}"
    tenant = principal.tenant_id
    app_filter = get_guard(request).app_filter
    # Headers to the upstream are built here from the verified token. Anything the
    # client sent (an X-Tenant-ID header, a "user" field) never decides the tenant.
    headers = {"X-Request-ID": request_id, "X-Tenant-ID": tenant}
    payload = body.model_dump(exclude_none=True)

    if body.stream:
        return await _stream(
            gw,
            principal,
            body,
            payload=payload,
            headers=headers,
            request_id=request_id,
            app_filter=app_filter,
        )

    try:
        completion = await gw.upstream.complete(payload, headers)
    except UpstreamError as exc:
        gw.metrics.upstream_errors.labels(str(exc.status)).inc()
        return openai_error(exc.status, exc.message, "upstream_error", "api_error")
    usage = Usage.model_validate(
        completion.get("usage") or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    )
    async with tenant_session(gw.sessionmaker, tenant, app_filter=app_filter) as db:
        db.add(_meter(gw, principal, body.model, usage, request_id, streamed=False, estimated=False))
        await db.commit()
    return JSONResponse(completion, headers={"X-Request-ID": request_id})


async def _stream(
    gw: Gateway,
    principal: Principal,
    body: ChatCompletionRequest,
    *,
    payload: dict[str, Any],
    headers: dict[str, str],
    request_id: str,
    app_filter: bool = True,
) -> Response:
    client_wants_usage = bool(body.stream_options and body.stream_options.include_usage)
    payload["stream_options"] = {"include_usage": True}  # the gateway always needs the count
    assert principal.tenant_id is not None
    tenant = principal.tenant_id

    try:
        upstream_cm = gw.upstream.stream(payload, headers)
        upstream = await upstream_cm.__aenter__()
    except UpstreamError as exc:
        gw.metrics.upstream_errors.labels(str(exc.status)).inc()
        return openai_error(exc.status, exc.message, "upstream_error", "api_error")

    async def relay() -> AsyncIterator[bytes]:
        usage: Usage | None = None
        streamed_words = 0
        try:
            async for line in upstream.aiter_lines():
                if not line.startswith("data: "):
                    continue
                data = line[6:]
                if data != "[DONE]":
                    chunk = json.loads(data)
                    if chunk.get("usage"):
                        usage = Usage.model_validate(chunk["usage"])
                        if not chunk.get("choices") and not client_wants_usage:
                            continue
                    for choice in chunk.get("choices") or []:
                        streamed_words += count_tokens(str((choice.get("delta") or {}).get("content") or ""))
                yield f"{line}\n\n".encode()
        finally:
            with anyio.move_on_after(5.0) as cleanup_scope:
                cleanup_scope.shield = True  # meter even if the client hung up, bounded at 5 s
                await upstream_cm.__aexit__(None, None, None)
                estimated = usage is None
                if usage is None:
                    prompt = sum(
                        count_tokens(m.content if isinstance(m.content, str) else "") for m in body.messages
                    )
                    usage = Usage(
                        prompt_tokens=prompt,
                        completion_tokens=streamed_words,
                        total_tokens=prompt + streamed_words,
                    )
                async with tenant_session(gw.sessionmaker, tenant, app_filter=app_filter) as db:
                    db.add(
                        _meter(
                            gw, principal, body.model, usage, request_id, streamed=True, estimated=estimated
                        )
                    )
                    await db.commit()

    return StreamingResponse(relay(), media_type="text/event-stream", headers={"X-Request-ID": request_id})


@router.get("/v1/usage", dependencies=[Depends(traced)])
async def list_usage(
    _: Annotated[Principal, Depends(require("usage:read"))],
    db: TenantDB,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> UsageList:
    rows = await db.scalars(select(UsageRecord).order_by(UsageRecord.created_at.desc()).limit(limit))
    return UsageList(data=[UsageOut.model_validate(r) for r in rows])


@router.get("/v1/usage/summary", dependencies=[Depends(traced)])
async def usage_summary(
    principal: Annotated[Principal, Depends(require("usage:read"))], db: TenantDB
) -> UsageSummary:
    result = await db.execute(
        select(
            UsageRecord.model,
            func.count(),
            func.coalesce(func.sum(UsageRecord.prompt_tokens), 0),
            func.coalesce(func.sum(UsageRecord.completion_tokens), 0),
            func.coalesce(func.sum(UsageRecord.total_tokens), 0),
        )
        .group_by(UsageRecord.model)
        .order_by(UsageRecord.model)
    )
    return UsageSummary(
        tenant_id=principal.tenant_id or "",
        data=[
            UsageSummaryRow(model=m, requests=n, prompt_tokens=p, completion_tokens=c, total_tokens=t)
            for m, n, p, c, t in result.tuples()
        ],
    )


async def _load(db: TenantDB, record_id: uuid.UUID) -> UsageRecord | None:
    record: UsageRecord | None = await db.scalar(select(UsageRecord).where(UsageRecord.id == record_id))
    return record


@router.get("/v1/usage/{record_id}", dependencies=[Depends(traced)], response_model=None)
async def get_usage(
    record_id: uuid.UUID, _: Annotated[Principal, Depends(require("usage:read"))], db: TenantDB
) -> UsageOut | JSONResponse:
    record = await _load(db, record_id)
    if record is None:
        return openai_error(404, "no such usage record", "not_found")
    return UsageOut.model_validate(record)


@router.patch("/v1/usage/{record_id}", dependencies=[Depends(traced)], response_model=None)
async def annotate_usage(
    record_id: uuid.UUID,
    patch: UsagePatch,
    _: Annotated[Principal, Depends(require("usage:annotate"))],
    db: TenantDB,
) -> UsageOut | JSONResponse:
    record = await _load(db, record_id)
    if record is None:
        return openai_error(404, "no such usage record", "not_found")
    record.cost_center = patch.cost_center
    await db.commit()
    return UsageOut.model_validate(record)


@router.delete("/v1/usage/{record_id}", dependencies=[Depends(traced)], status_code=204, response_model=None)
async def delete_usage(
    record_id: uuid.UUID, _: Annotated[Principal, Depends(require("usage:delete"))], db: TenantDB
) -> Response:
    record = await _load(db, record_id)
    if record is None:
        return openai_error(404, "no such usage record", "not_found")
    await db.delete(record)
    await db.commit()
    return Response(status_code=204)


def create_app(
    settings: Settings | None = None,
    *,
    idp_transport: httpx.AsyncBaseTransport | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    redis: Redis | None = None,
    engine: AsyncEngine | None = None,
    app_filter: bool = True,
    span_exporter: Any = None,
) -> FastAPI:
    """Build the app. The keyword arguments let tests swap in in-process fakes."""
    settings = settings or Settings()
    engine = engine or create_async_engine(
        settings.database_url, pool_size=settings.database_pool_size, pool_pre_ping=True
    )
    idp_client = httpx.AsyncClient(transport=idp_transport, timeout=5.0)
    jwks = JWKSCache(
        settings.jwks_url,
        http_client=idp_client,
        ttl=settings.jwks_ttl_seconds,
        min_refresh_interval=settings.jwks_min_refresh_seconds,
    )
    policy = TokenPolicy(
        issuer=settings.oidc_issuer,
        audience=settings.oidc_audience,
        leeway=settings.token_leeway_seconds,
        tenant_claim=settings.oidc_tenant_claim,
        role_clients=(settings.oidc_role_client,),
        token_type="Bearer",
    )
    if redis is None and settings.redis_url:
        redis = Redis.from_url(settings.redis_url)
    limiter = (
        TokenBucketLimiter(redis, BucketConfig(settings.rate_limit_capacity, settings.rate_limit_per_second))
        if redis is not None
        else None
    )
    upstream_auth: ClientCredentials | None = None
    if settings.upstream_token_url and settings.upstream_client_id and settings.upstream_client_secret:
        upstream_auth = ClientCredentials(
            settings.upstream_token_url,
            settings.upstream_client_id,
            settings.upstream_client_secret.get_secret_value(),
            http_client=idp_client,
        )
    upstream = Upstream(
        settings.upstream_url,
        auth=upstream_auth,
        transport=upstream_transport,
        timeout=settings.upstream_timeout_seconds,
    )
    metrics = Metrics()
    sessionmaker = tenant_sessionmaker(engine)
    state = Gateway(settings, engine, sessionmaker, upstream, metrics, redis, upstream_auth, jwks)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        await upstream.aclose()
        await idp_client.aclose()
        if redis is not None:
            await redis.aclose()
        await engine.dispose()

    app = FastAPI(
        title="inference-gateway",
        version="0.1.0",
        description="OpenAI-compatible gateway with per-tenant auth, isolation, rate limits and metering.",
        lifespan=lifespan,
    )
    app.state.gateway = state
    install(
        app,
        TenantGuard(
            validator=TokenValidator(policy, jwks),
            permissions=RolePermissions(ROLE_PERMISSIONS),
            sessionmaker=sessionmaker,
            limiter=limiter,
            app_filter=app_filter,
            on_reject=lambda reason: metrics.auth_rejections.labels(reason).inc(),
        ),
    )
    app.include_router(router)
    app.add_middleware(MetricsMiddleware, metrics=metrics)
    if settings.otel_enabled or span_exporter is not None:
        setup_tracing(
            app,
            service_name=settings.otel_service_name,
            engine=engine,
            upstream_client=upstream.client,
            exporter=span_exporter,
        )
    return app
