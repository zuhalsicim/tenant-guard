# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator
from tenant_guard.errors import AuthenticationError, IdentityProviderUnavailable, RejectReason
from tenant_guard.testing import LocalIssuer, ManualClock


async def test_warm_cache_needs_no_network(issuer: LocalIssuer, validator: TokenValidator) -> None:
    for _ in range(100):
        await validator.validate(issuer.token())
    assert issuer.jwks_requests == 1


async def test_ttl_expiry_refetches(
    issuer: LocalIssuer, validator: TokenValidator, clock: ManualClock
) -> None:
    await validator.validate(issuer.token())
    clock.advance(validator.jwks.ttl - 1)
    await validator.validate(issuer.token())
    assert issuer.jwks_requests == 1
    clock.advance(2)
    await validator.validate(issuer.token())
    assert issuer.jwks_requests == 2


async def test_cold_cache_is_single_flight(issuer: LocalIssuer, validator: TokenValidator) -> None:
    tokens = [issuer.token(sub=f"u{i}") for i in range(50)]
    principals = await asyncio.gather(*(validator.validate(t) for t in tokens))
    assert len(principals) == 50
    assert issuer.jwks_requests == 1


async def test_unknown_kid_flood_is_rate_limited(
    issuer: LocalIssuer, validator: TokenValidator, clock: ManualClock
) -> None:
    await validator.validate(issuer.token())
    clock.advance(validator.jwks.min_refresh_interval)
    for i in range(200):
        with pytest.raises(AuthenticationError) as info:
            await validator.validate(issuer.sign(issuer.claims(), kid=f"made-up-{i}"))
        assert info.value.reason is RejectReason.UNKNOWN_KEY
    assert issuer.jwks_requests == 2  # one initial fetch, one refresh for the first unknown kid


async def test_rotation_is_picked_up_after_refresh_interval(
    issuer: LocalIssuer, validator: TokenValidator, clock: ManualClock
) -> None:
    await validator.validate(issuer.token())
    issuer.rotate()
    # Right after a fetch the refresh is rate limited, so the new kid is not found yet ...
    with pytest.raises(AuthenticationError):
        await validator.validate(issuer.token())
    # ... and is accepted once the interval has passed.
    clock.advance(validator.jwks.min_refresh_interval)
    assert (await validator.validate(issuer.token())).tenant_id == "acme"


def _flaky_idp(issuer: LocalIssuer, state: dict[str, bool]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if state["down"]:
            return httpx.Response(503)
        return issuer.handle(request)

    return httpx.MockTransport(handle)


async def test_stale_keys_survive_a_short_outage_then_fail_closed(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock
) -> None:
    state = {"down": False}
    async with httpx.AsyncClient(transport=_flaky_idp(issuer, state)) as client:
        jwks = JWKSCache(issuer.jwks_url, http_client=client, clock=clock, ttl=300, stale_if_error=600)
        validator = TokenValidator(policy, jwks)
        await validator.validate(issuer.token())
        state["down"] = True
        clock.advance(400)  # past the TTL, inside stale_if_error
        assert (await validator.validate(issuer.token())).tenant_id == "acme"
        clock.advance(600)  # past TTL + stale_if_error
        with pytest.raises(IdentityProviderUnavailable):
            await validator.validate(issuer.token())
        state["down"] = False
        clock.advance(jwks.min_refresh_interval)
        assert (await validator.validate(issuer.token())).tenant_id == "acme"


async def test_idp_down_on_cold_start(issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock) -> None:
    async with httpx.AsyncClient(transport=_flaky_idp(issuer, {"down": True})) as client:
        validator = TokenValidator(policy, JWKSCache(issuer.jwks_url, http_client=client, clock=clock))
        with pytest.raises(IdentityProviderUnavailable):
            await validator.validate(issuer.token())


async def test_non_signing_and_symmetric_keys_are_ignored(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock
) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        doc = issuer.jwks()
        enc = dict(doc["keys"][0], kid="enc-key", use="enc")
        doc["keys"] += [enc, {"kty": "oct", "kid": "hmac", "k": "c2VjcmV0"}, {"kty": "RSA", "kid": "broken"}]
        return httpx.Response(200, json=doc)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        jwks = JWKSCache(issuer.jwks_url, http_client=client, clock=clock)
        validator = TokenValidator(policy, jwks)
        await validator.validate(issuer.token())
        assert jwks.key_ids == {issuer.active_kid}


async def test_discovery(issuer: LocalIssuer, policy: TokenPolicy, idp_client: httpx.AsyncClient) -> None:
    validator = await TokenValidator.from_discovery(policy, http_client=idp_client)
    assert validator.jwks.jwks_url == issuer.jwks_url
    assert (await validator.validate(issuer.token())).subject == "user-1"
    await validator.jwks.aclose()
    assert not idp_client.is_closed


async def test_discovery_closes_the_client_it_created(
    issuer: LocalIssuer, policy: TokenPolicy, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[httpx.AsyncClient] = []
    real_client = httpx.AsyncClient

    def tracking_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs.setdefault("transport", issuer.transport())
        client: httpx.AsyncClient = real_client(*args, **kwargs)
        created.append(client)
        return client

    monkeypatch.setattr("tenant_guard.auth.tokens.httpx.AsyncClient", tracking_client)
    validator = await TokenValidator.from_discovery(policy)
    assert len(created) == 1
    assert not created[0].is_closed
    await validator.jwks.aclose()
    assert created[0].is_closed


async def test_discovery_rejects_issuer_mismatch(issuer: LocalIssuer, policy: TokenPolicy) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"issuer": "https://evil.test/realms/x", "jwks_uri": issuer.jwks_url})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(ValueError, match="names issuer"):
            await TokenValidator.from_discovery(policy, http_client=client)


async def test_validator_factory_options(make_validator: Callable[..., TokenValidator]) -> None:
    validator = make_validator(ttl=5.0, min_refresh_interval=1.0)
    assert validator.jwks.ttl == 5.0
