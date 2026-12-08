# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""An async JWKS cache that survives key rotation without hammering the identity provider.

Rules, in order:

1. Keys are cached for ``ttl`` seconds. A fresh cache answers without network I/O.
2. A token whose ``kid`` is not in the cache triggers one refresh, because the
   identity provider may have rotated to a new key. To stop a stream of tokens
   with made-up ``kid`` values from turning into a stream of requests to the
   identity provider, such refreshes happen at most once per
   ``min_refresh_interval`` seconds.
3. Concurrent callers share one in-flight refresh (single flight).
4. A refresh replaces the whole key set, so a key the identity provider has
   retired stops verifying tokens after the next refresh.
5. If a refresh fails, the previous keys keep working for ``stale_if_error``
   seconds past their expiry; after that, validation fails with
   :class:`IdentityProviderUnavailable` instead of accepting tokens on keys
   nobody can confirm any more.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

from tenant_guard.errors import AuthenticationError, IdentityProviderUnavailable, RejectReason

log = logging.getLogger(__name__)

_SUPPORTED_KTY = frozenset({"RSA", "EC", "OKP"})


@dataclass(frozen=True, slots=True)
class SigningKey:
    kid: str
    jwk: jwt.PyJWK
    alg: str | None
    """The algorithm the JWK declares, if it declares one."""


class JWKSCache:
    def __init__(
        self,
        jwks_url: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        owns_client: bool = False,
        ttl: float = 300.0,
        min_refresh_interval: float = 10.0,
        stale_if_error: float = 3600.0,
        timeout: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.jwks_url = jwks_url
        # A client constructed here is always closed by aclose. A client handed
        # in is closed only when the caller transferred ownership.
        if http_client is None:
            self._client = httpx.AsyncClient(timeout=timeout)
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = owns_client
        self.ttl = ttl
        self.min_refresh_interval = min_refresh_interval
        self.stale_if_error = stale_if_error
        self._clock = clock
        self._keys: dict[str, SigningKey] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None
        self._lock = asyncio.Lock()
        self.fetch_count = 0

    @property
    def key_ids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def _is_fresh(self) -> bool:
        return self._fetched_at is not None and self._clock() - self._fetched_at < self.ttl

    def _is_usable_when_stale(self) -> bool:
        return (
            self._fetched_at is not None and self._clock() - self._fetched_at < self.ttl + self.stale_if_error
        )

    def _may_attempt(self) -> bool:
        return self._last_attempt is None or self._clock() - self._last_attempt >= self.min_refresh_interval

    async def get_key(self, kid: str) -> SigningKey:
        if not self._is_fresh() and self._may_attempt():
            await self._refresh(reason="expired")
        if not self._is_usable_when_stale():
            raise IdentityProviderUnavailable("no signing keys could be fetched recently")
        key = self._keys.get(kid)
        if key is not None:
            return key
        # Unknown kid: the provider may have rotated keys. Refresh once, rate-limited.
        if self._may_attempt():
            await self._refresh(reason="unknown_kid")
            key = self._keys.get(kid)
            if key is not None:
                return key
        raise AuthenticationError(RejectReason.UNKNOWN_KEY, f"no signing key with kid {kid!r}")

    async def _refresh(self, *, reason: str) -> None:
        attempt_seen = self._last_attempt
        async with self._lock:
            if self._last_attempt != attempt_seen:
                return  # another caller refreshed (or tried to) while we waited; reuse its outcome
            self._last_attempt = self._clock()
            try:
                keys = await self._fetch()
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("JWKS refresh (%s) from %s failed: %s", reason, self.jwks_url, exc)
                if self._is_usable_when_stale():
                    return
                raise IdentityProviderUnavailable(f"cannot fetch signing keys: {exc}") from exc
            self._keys = keys
            self._fetched_at = self._clock()
            log.debug("JWKS refreshed (%s): %d keys", reason, len(keys))

    async def _fetch(self) -> dict[str, SigningKey]:
        self.fetch_count += 1
        response = await self._client.get(self.jwks_url, headers={"Accept": "application/json"})
        response.raise_for_status()
        document: Any = response.json()
        if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
            raise ValueError("JWKS document has no 'keys' list")
        keys: dict[str, SigningKey] = {}
        for raw in document["keys"]:
            if not isinstance(raw, dict):
                continue
            kid, kty = raw.get("kid"), raw.get("kty")
            if not isinstance(kid, str) or kty not in _SUPPORTED_KTY or raw.get("use", "sig") != "sig":
                continue  # encryption keys and symmetric keys never verify access tokens
            try:
                alg = raw.get("alg")
                keys[kid] = SigningKey(kid, jwt.PyJWK(raw), alg if isinstance(alg, str) else None)
            except jwt.PyJWTError as exc:
                log.warning("skipping unusable JWK %s: %s", kid, exc)
        return keys

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
