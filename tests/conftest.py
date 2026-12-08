# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

from collections.abc import AsyncIterator, Callable

import httpx
import pytest

from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator
from tenant_guard.testing import LocalIssuer, ManualClock


@pytest.fixture
def issuer() -> LocalIssuer:
    return LocalIssuer()


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
async def idp_client(issuer: LocalIssuer) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=issuer.transport()) as client:
        yield client


@pytest.fixture
def policy(issuer: LocalIssuer) -> TokenPolicy:
    return TokenPolicy(
        issuer=issuer.issuer,
        audience=issuer.audience,
        role_clients=(issuer.client_id,),
        token_type="Bearer",
        leeway=30,
    )


@pytest.fixture
def make_validator(
    issuer: LocalIssuer, idp_client: httpx.AsyncClient, policy: TokenPolicy, clock: ManualClock
) -> Callable[..., TokenValidator]:
    def make(**jwks_options: float) -> TokenValidator:
        jwks = JWKSCache(
            issuer.jwks_url,
            http_client=idp_client,
            owns_client=False,
            clock=clock,
            **jwks_options,
        )
        return TokenValidator(policy, jwks)

    return make


@pytest.fixture
def validator(make_validator: Callable[..., TokenValidator]) -> TokenValidator:
    return make_validator()
