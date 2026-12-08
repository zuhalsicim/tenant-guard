# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Validation of OIDC access tokens (signed JWTs) issued by Keycloak or any OIDC provider."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

from tenant_guard.auth.introspection import TokenIntrospector
from tenant_guard.auth.jwks import JWKSCache
from tenant_guard.auth.principal import Principal
from tenant_guard.errors import AuthenticationError, RejectReason

# Asymmetric algorithms only. Accepting HS256 next to RS256 opens the classic
# "algorithm confusion" hole where the public key is used as an HMAC secret.
DEFAULT_ALGORITHMS = ("RS256", "PS256", "ES256", "EdDSA")

TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


@dataclass(frozen=True, slots=True)
class TokenPolicy:
    """What a token must look like to be accepted."""

    issuer: str
    audience: str
    algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS
    leeway: float = 30.0
    """Seconds of clock skew tolerated on ``exp``, ``nbf`` and ``iat``."""
    tenant_claim: str | None = "tenant_id"
    """Dotted path of the claim that names the tenant, or ``None`` for tenant-less services."""
    require_tenant: bool = True
    include_realm_roles: bool = True
    role_clients: tuple[str, ...] = ()
    """Keycloak clients whose client roles (``resource_access.<client>.roles``) count as roles."""
    token_type: str | None = None
    """Required value of the ``typ`` claim. Keycloak puts ``Bearer`` in access tokens and
    ``ID`` in ID tokens, so ``"Bearer"`` stops ID tokens from being used as access tokens."""
    required_claims: tuple[str, ...] = ("exp", "iat", "iss", "sub", "aud")


def _claim(claims: Mapping[str, Any], path: str) -> Any:
    value: Any = claims
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return None
        value = value[part]
    return value


def extract_tenant(claims: Mapping[str, Any], path: str) -> str | None:
    """Read the tenant from a claim.

    Accepts a plain string, or a Keycloak ``organization`` claim that holds exactly one
    organisation (as a one-element list or a one-key object). Anything ambiguous is refused.
    """
    value = _claim(claims, path)
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    elif isinstance(value, Mapping) and len(value) == 1:
        value = next(iter(value))
    if isinstance(value, str) and TENANT_ID_PATTERN.fullmatch(value):
        return value
    return None


def extract_roles(claims: Mapping[str, Any], policy: TokenPolicy) -> frozenset[str]:
    roles: set[str] = set()
    if policy.include_realm_roles:
        realm = _claim(claims, "realm_access.roles")
        if isinstance(realm, list):
            roles.update(r for r in realm if isinstance(r, str))
    resource_access = claims.get("resource_access")
    if isinstance(resource_access, Mapping):
        for client in policy.role_clients:
            entry = resource_access.get(client)
            client_roles = entry.get("roles") if isinstance(entry, Mapping) else None
            if isinstance(client_roles, list):
                roles.update(r for r in client_roles if isinstance(r, str))
    return frozenset(roles)


class TokenValidator:
    """Verifies signature, issuer, audience, expiry and not-before, then builds a :class:`Principal`.

    When ``introspection`` is set, a locally valid token is still refused if that endpoint
    reports it inactive. Local checks run first, so a bad signature never reaches it.
    """

    def __init__(
        self,
        policy: TokenPolicy,
        jwks: JWKSCache,
        *,
        introspection: TokenIntrospector | None = None,
    ) -> None:
        self.policy = policy
        self.jwks = jwks
        self.introspection = introspection

    @classmethod
    async def from_discovery(
        cls,
        policy: TokenPolicy,
        *,
        http_client: httpx.AsyncClient | None = None,
        introspection: TokenIntrospector | None = None,
        **jwks_options: Any,
    ) -> TokenValidator:
        """Find the JWKS URL from ``{issuer}/.well-known/openid-configuration``.

        A client created here is owned by the cache, so ``jwks.aclose`` closes it.
        A client the caller passed stays the caller's to close.
        """
        created_client = http_client is None
        client = httpx.AsyncClient(timeout=5.0) if http_client is None else http_client
        handed_off = False
        try:
            response = await client.get(policy.issuer.rstrip("/") + "/.well-known/openid-configuration")
            response.raise_for_status()
            metadata = response.json()
            if metadata.get("issuer") != policy.issuer:
                raise ValueError(
                    f"discovery document names issuer {metadata.get('issuer')!r}, not {policy.issuer!r}"
                )
            validator = cls(
                policy,
                JWKSCache(
                    metadata["jwks_uri"],
                    http_client=client,
                    owns_client=created_client,
                    **jwks_options,
                ),
                introspection=introspection,
            )
            handed_off = True
            return validator
        finally:
            if created_client and not handed_off:
                await client.aclose()

    async def validate(self, token: str) -> Principal:
        policy = self.policy
        try:
            header = jwt.get_unverified_header(token)
        except jwt.DecodeError as exc:
            raise AuthenticationError(RejectReason.MALFORMED, str(exc)) from exc
        alg = header.get("alg")
        if alg not in policy.algorithms:
            raise AuthenticationError(RejectReason.UNSUPPORTED_ALGORITHM, f"alg {alg!r} is not accepted")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthenticationError(RejectReason.UNKNOWN_KEY, "token header has no kid")

        signing_key = await self.jwks.get_key(kid)
        if signing_key.alg is not None and signing_key.alg != alg:
            raise AuthenticationError(
                RejectReason.UNSUPPORTED_ALGORITHM, f"key {kid!r} is for {signing_key.alg}"
            )

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=signing_key.jwk.key,
                algorithms=[alg],
                audience=policy.audience,
                issuer=policy.issuer,
                leeway=policy.leeway,
                options={"require": list(policy.required_claims), "verify_iat": True},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError(RejectReason.EXPIRED, str(exc)) from exc
        except jwt.ImmatureSignatureError as exc:
            raise AuthenticationError(RejectReason.NOT_YET_VALID, str(exc)) from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError(RejectReason.BAD_AUDIENCE, str(exc)) from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError(RejectReason.BAD_ISSUER, str(exc)) from exc
        except jwt.MissingRequiredClaimError as exc:
            raise AuthenticationError(RejectReason.MISSING_CLAIM, str(exc)) from exc
        except jwt.InvalidSignatureError as exc:
            raise AuthenticationError(RejectReason.BAD_SIGNATURE, str(exc)) from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(RejectReason.MALFORMED, str(exc)) from exc

        if policy.token_type is not None and claims.get("typ") != policy.token_type:
            raise AuthenticationError(RejectReason.BAD_TOKEN_TYPE, f"typ is {claims.get('typ')!r}")

        tenant_id: str | None = None
        if policy.tenant_claim is not None:
            tenant_id = extract_tenant(claims, policy.tenant_claim)
            if tenant_id is None and policy.require_tenant:
                raise AuthenticationError(
                    RejectReason.MISSING_TENANT, f"no valid {policy.tenant_claim!r} claim"
                )

        if self.introspection is not None:
            await self.introspection.require_active(token)

        scope = claims.get("scope")
        client_id = claims.get("azp") or claims.get("client_id")
        return Principal(
            subject=str(claims["sub"]),
            tenant_id=tenant_id,
            roles=extract_roles(claims, policy),
            scopes=frozenset(scope.split()) if isinstance(scope, str) else frozenset(),
            client_id=client_id if isinstance(client_id, str) else None,
            claims=claims,
        )
