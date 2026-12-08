# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""tenant_guard: multi-tenancy and OIDC authentication for FastAPI services."""

from tenant_guard.auth import (
    ClientCredentials,
    JWKSCache,
    Principal,
    TokenIntrospector,
    TokenPolicy,
    TokenValidator,
)
from tenant_guard.dependencies import (
    CurrentPrincipal,
    TenantDB,
    TenantGuard,
    authenticate,
    install,
    rate_limit,
    require,
    tenant_db,
)
from tenant_guard.errors import (
    AuthenticationError,
    CrossTenantWriteError,
    IdentityProviderUnavailable,
    PermissionDenied,
    RejectReason,
    TenantContextError,
)
from tenant_guard.ratelimit import BucketConfig, RateDecision, TokenBucketLimiter
from tenant_guard.rbac import RolePermissions
from tenant_guard.tenancy import TenantScoped, system_session, tenant_session, tenant_sessionmaker

__version__ = "1.0.1"

__all__ = [
    "AuthenticationError",
    "BucketConfig",
    "ClientCredentials",
    "CrossTenantWriteError",
    "CurrentPrincipal",
    "IdentityProviderUnavailable",
    "JWKSCache",
    "PermissionDenied",
    "Principal",
    "RateDecision",
    "RejectReason",
    "RolePermissions",
    "TenantContextError",
    "TenantDB",
    "TenantGuard",
    "TenantScoped",
    "TokenBucketLimiter",
    "TokenIntrospector",
    "TokenPolicy",
    "TokenValidator",
    "authenticate",
    "install",
    "rate_limit",
    "require",
    "system_session",
    "tenant_db",
    "tenant_session",
    "tenant_sessionmaker",
]
