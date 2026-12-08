# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Zuhal Karadavut

"""The example gateway end to end, in one process: local issuer, fake upstream, SQLite, fake Redis."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy.ext.asyncio import create_async_engine

from inference_gateway.local import LocalStack, build_local_stack
from inference_gateway.models import Base

CHAT = {"model": "fake-small", "messages": [{"role": "user", "content": "hello there general kenobi"}]}


@pytest.fixture
async def stack(tmp_path: Path) -> AsyncIterator[LocalStack]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'gw.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    stack = build_local_stack(engine, redis=FakeAsyncRedis(), rate_limit=(5, 0.001))
    yield stack
    await stack.aclose()
    await engine.dispose()


async def test_no_token(stack: LocalStack) -> None:
    response = await stack.client().get("/v1/models")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "missing_token"


async def test_bad_token_gets_rfc6750_challenge(stack: LocalStack) -> None:
    token = stack.token("acme", "member", audience="wrong")
    response = await stack.client(token).get("/v1/models")
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]
    assert response.json()["error"]["code"] == "bad_audience"


async def test_models_for_viewer(stack: LocalStack) -> None:
    response = await stack.client(stack.token("acme", "viewer")).get("/v1/models")
    assert response.status_code == 200
    assert [m["id"] for m in response.json()["data"]] == ["fake-small", "fake-large"]


async def test_viewer_cannot_invoke(stack: LocalStack) -> None:
    response = await stack.client(stack.token("acme", "viewer")).post("/v1/chat/completions", json=CHAT)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "insufficient_permission"


async def test_no_roles_no_access(stack: LocalStack) -> None:
    response = await stack.client(stack.token("acme")).get("/v1/usage")
    assert response.status_code == 403


async def test_chat_completion_is_metered_for_the_token_tenant(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    response = await member.post(
        "/v1/chat/completions", json=CHAT, headers={"X-Tenant-ID": "globex"}
    )  # a spoof attempt, ignored
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["choices"][0]["message"]["content"] == "Echo: hello there general kenobi"
    assert body["usage"] == {"prompt_tokens": 4, "completion_tokens": 5, "total_tokens": 9}
    assert stack.upstream_app.state.last_headers["x-tenant-id"] == "acme"

    usage = (await member.get("/v1/usage")).json()["data"]
    assert len(usage) == 1
    assert usage[0]["tenant_id"] == "acme"
    assert usage[0]["total_tokens"] == 9
    globex = await stack.client(stack.token("globex", "admin")).get("/v1/usage")
    assert globex.json()["data"] == []


async def test_upstream_call_uses_a_client_credentials_token(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    for _ in range(3):
        assert (await member.post("/v1/chat/completions", json=CHAT)).status_code == 200
    assert stack.issuer.token_requests == 1  # fetched once, then cached


async def test_streaming_relays_chunks_and_meters(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    response = await member.post("/v1/chat/completions", json={**CHAT, "stream": True})
    assert response.status_code == 200
    events = [line[6:] for line in response.text.splitlines() if line.startswith("data: ")]
    assert events[-1] == "[DONE]"
    chunks = [json.loads(e) for e in events[:-1]]
    text = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks if c["choices"])
    assert text == "Echo: hello there general kenobi"
    assert not any("usage" in c for c in chunks)  # the client did not ask for usage
    record = (await member.get("/v1/usage")).json()["data"][0]
    assert record["streamed"] is True
    assert record["estimated"] is False
    assert record["completion_tokens"] == 5


async def test_streaming_with_include_usage(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    body = {**CHAT, "stream": True, "stream_options": {"include_usage": True}}
    response = await member.post("/v1/chat/completions", json=body)
    events = [
        json.loads(line[6:])
        for line in response.text.splitlines()
        if line.startswith("data: ") and line != "data: [DONE]"
    ]
    assert events[-1]["usage"]["total_tokens"] == 9


async def test_unknown_model(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    response = await member.post("/v1/chat/completions", json={**CHAT, "model": "gpt-9"})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "model_not_found"


async def test_rate_limit_is_per_tenant(stack: LocalStack) -> None:
    acme = stack.client(stack.token("acme", "member"))
    statuses = [(await acme.post("/v1/chat/completions", json=CHAT)).status_code for _ in range(7)]
    assert statuses == [200] * 5 + [429] * 2
    limited = await acme.post("/v1/chat/completions", json=CHAT)
    assert limited.json()["error"]["code"] == "rate_limited"
    assert int(limited.headers["Retry-After"]) >= 1
    globex = stack.client(stack.token("globex", "member"))
    assert (await globex.post("/v1/chat/completions", json=CHAT)).status_code == 200


async def test_forbidden_callers_do_not_spend_the_budget(stack: LocalStack) -> None:
    viewer = stack.client(stack.token("acme", "viewer"))
    for _ in range(10):
        assert (await viewer.post("/v1/chat/completions", json=CHAT)).status_code == 403
    member = stack.client(stack.token("acme", "member"))
    assert (await member.post("/v1/chat/completions", json=CHAT)).status_code == 200


async def test_usage_annotate_and_delete_follow_roles(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    await member.post("/v1/chat/completions", json=CHAT)
    record_id = (await member.get("/v1/usage")).json()["data"][0]["id"]

    viewer = stack.client(stack.token("acme", "viewer"))
    assert (await viewer.patch(f"/v1/usage/{record_id}", json={"cost_center": "x"})).status_code == 403
    patched = await member.patch(f"/v1/usage/{record_id}", json={"cost_center": "ml-team"})
    assert patched.json()["cost_center"] == "ml-team"
    assert (await member.delete(f"/v1/usage/{record_id}")).status_code == 403

    globex_admin = stack.client(stack.token("globex", "admin"))
    assert (await globex_admin.get(f"/v1/usage/{record_id}")).status_code == 404
    assert (await globex_admin.delete(f"/v1/usage/{record_id}")).status_code == 404

    admin = stack.client(stack.token("acme", "admin"))
    assert (await admin.delete(f"/v1/usage/{record_id}")).status_code == 204
    assert (await admin.get(f"/v1/usage/{record_id}")).status_code == 404


async def test_usage_summary(stack: LocalStack) -> None:
    member = stack.client(stack.token("acme", "member"))
    for model in ("fake-small", "fake-small", "fake-large"):
        await member.post("/v1/chat/completions", json={**CHAT, "model": model})
    await stack.client(stack.token("globex", "member")).post("/v1/chat/completions", json=CHAT)
    summary = (await member.get("/v1/usage/summary")).json()
    assert summary["tenant_id"] == "acme"
    assert {row["model"]: row["requests"] for row in summary["data"]} == {"fake-large": 1, "fake-small": 2}


async def test_metrics_and_health(stack: LocalStack) -> None:
    client = stack.client()
    await stack.client(stack.token("acme", "member")).post("/v1/chat/completions", json=CHAT)
    await client.get("/v1/models")  # 401
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    ready = await client.get("/readyz")
    assert ready.status_code == 200, ready.text
    text = (await client.get("/metrics")).text
    assert 'gateway_tokens_total{kind="prompt",model="fake-small"} 4.0' in text
    assert 'gateway_tokens_total{kind="completion",model="fake-small"} 5.0' in text
    assert "tenant=" not in text
    assert "acme" not in text
    assert 'gateway_auth_rejections_total{reason="missing_token"} 1.0' in text
    assert 'route="/v1/chat/completions"' in text
    assert "/v1/usage/{record_id}" not in text or 'route="/v1/usage/{record_id}"' in text


async def test_metrics_does_not_expose_per_tenant_totals(stack: LocalStack) -> None:
    await stack.client(stack.token("acme", "member")).post("/v1/chat/completions", json=CHAT)
    await stack.client(stack.token("globex", "member")).post(
        "/v1/chat/completions",
        json={"model": "fake-small", "messages": [{"role": "user", "content": "one two"}]},
    )

    unauth = await stack.client().get("/metrics")
    assert unauth.status_code == 200
    body = unauth.text
    assert "tenant=" not in body
    assert "acme" not in body
    assert "globex" not in body
    assert 'gateway_tokens_total{kind="prompt",model="fake-small"} 6.0' in body
    assert 'gateway_tokens_total{kind="completion",model="fake-small"} 8.0' in body

    acme_summary = (await stack.client(stack.token("acme", "viewer")).get("/v1/usage/summary")).json()
    globex_summary = (await stack.client(stack.token("globex", "viewer")).get("/v1/usage/summary")).json()
    assert acme_summary["data"][0]["prompt_tokens"] == 4
    assert globex_summary["data"][0]["prompt_tokens"] == 2


async def test_tracing_tags_spans_with_tenant(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'trace.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    exporter = InMemorySpanExporter()
    stack = build_local_stack(engine, span_exporter=exporter)
    try:
        response = await stack.client(stack.token("acme", "member")).post("/v1/chat/completions", json=CHAT)
        assert response.status_code == 200
        spans = exporter.get_finished_spans()
        server = [s for s in spans if s.attributes and s.attributes.get("tenant.id") == "acme"]
        assert server, [s.name for s in spans]
        names = {s.name for s in spans}
        assert any("POST" in n for n in names)
        assert any(
            n.startswith(("INSERT", "BEGIN", "COMMIT", "SELECT", "connect")) or "sqlite" in n for n in names
        ), names
    finally:
        await stack.aclose()
        await engine.dispose()


async def test_client_hanging_up_mid_stream_is_still_metered(tmp_path: Path) -> None:
    """The upstream streams slowly and never sends usage; the client leaves after the first chunk."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'hangup.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def slow_events() -> AsyncIterator[bytes]:
        for i, word in enumerate(["Echo:", "one", "two", "three", "four", "five"]):
            chunk = {"choices": [{"index": 0, "delta": {"content": word if i == 0 else " " + word}}]}
            yield f"data: {json.dumps(chunk)}\n\n".encode()
            await asyncio.sleep(0.05)
        yield b"data: [DONE]\n\n"

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=slow_events())

    stack = build_local_stack(engine, upstream_transport=httpx.MockTransport(upstream))
    body = json.dumps({**CHAT, "stream": True}).encode()
    first_chunk = asyncio.Event()
    request_sent = False

    async def receive() -> dict[str, object]:
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await first_chunk.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, object]) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            first_chunk.set()

    token = stack.token("acme", "member")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/chat/completions",
        "raw_path": b"/v1/chat/completions",
        "query_string": b"",
        "root_path": "",
        "client": ("127.0.0.1", 1),
        "server": ("gateway.test", 80),
        "headers": [
            (b"host", b"gateway.test"),
            (b"content-type", b"application/json"),
            (b"authorization", f"Bearer {token}".encode()),
        ],
    }
    try:
        await asyncio.wait_for(stack.app(scope, receive, send), timeout=5)  # type: ignore[arg-type]
        records = (await stack.client(token).get("/v1/usage")).json()["data"]
        assert len(records) == 1
        assert records[0]["streamed"] is True
        assert records[0]["estimated"] is True  # no usage chunk arrived; counted at the gateway
        assert 1 <= records[0]["completion_tokens"] < 6  # only what was relayed before the hang-up
    finally:
        await stack.aclose()
        await engine.dispose()
