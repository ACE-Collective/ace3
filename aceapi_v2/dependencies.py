"""FastAPI dependencies for authentication and authorization.

Supports dual authentication:
- API Key (x-ace-auth header) - for M2M / service / agent authentication
- Flask session cookie - for the browser GUI (temporary, until the Flask GUI is retired)
"""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Optional
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Query, Request, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy.ext.asyncio import AsyncSession

from aceapi_v2.auth import (
    API_AUTH_TYPE_CONFIG,
    API_AUTH_TYPE_USER,
    API_CREDENTIAL_SESSION,
    API_HEADER_NAME,
    ApiAuthResult,
    verify_api_key,
    verify_flask_session,
)
from aceapi_v2.database import get_async_session
from saq.gui.filter_screens import ALERTS_SCREEN, FILTER_SCREENS
from saq.permissions.catalog import SESSION_ONLY_PAIRS
from saq.permissions.logic import key_scope_allows, user_has_permission_async

# Security scheme - appears in the Swagger UI "Authorize" dialog
api_key_header = APIKeyHeader(
    name=API_HEADER_NAME,
    scheme_name="API Key",
    description="API key for machine-to-machine authentication",
    auto_error=False,
)


# Methods that cannot change state, and so cannot be a CSRF target.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def _request_hostname(request: Request) -> Optional[str]:
    """The hostname this request was addressed to, port stripped, honouring the reverse proxy."""
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    host = host.split(",")[0].strip()  # x-forwarded-host may be a list
    if not host:
        return None
    return urlsplit(f"//{host}").hostname


def _reject_cross_site_cookie_write(request: Request) -> None:
    """Reject state-changing requests authenticated by the Flask session cookie unless they are
    same-origin.

    Cookie authentication is the only CSRF-exposed path here: an attacker's page cannot make a
    browser attach an `x-ace-auth` header or a bearer token, but it *can* make it send cookies.

    Both signals used below are set by the browser and cannot be forged by page JavaScript:
      * `Sec-Fetch-Site` is sent by modern browsers and states the request's site relationship.
      * `Origin` is sent on every cross-origin request and on same-origin state-changing requests.

    A cookie-authenticated write carrying neither signal is not a browser request we recognize, and
    cookie auth exists solely for the Flask GUI, so it is refused. Non-browser clients should use an
    API key or a bearer token, neither of which reaches this check.
    """
    if request.method.upper() in SAFE_METHODS:
        return

    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None:
        # "none" means a user-initiated navigation (typing a URL, a bookmark); not cross-site.
        if fetch_site in ("same-origin", "none"):
            return
        logging.warning("rejected cross-site cookie-authenticated %s (sec-fetch-site=%s)", request.method, fetch_site)
        raise HTTPException(status_code=403, detail="cross-site request rejected")

    origin = request.headers.get("origin")
    if origin:
        host = _request_hostname(request)
        # Compare hostnames, not netlocs: the reverse proxy forwards `Host: $host`, which drops the
        # port, so an Origin of "https://ace.example.com:8443" would never equal a Host of
        # "ace.example.com". Browsers reach this branch only when Sec-Fetch-Site is absent.
        if host and urlsplit(origin).hostname == host:
            return
        logging.warning("rejected cross-origin cookie-authenticated %s (origin=%s host=%s)", request.method, origin, host)
        raise HTTPException(status_code=403, detail="cross-site request rejected")

    logging.warning("rejected cookie-authenticated %s with no Origin or Sec-Fetch-Site header", request.method)
    raise HTTPException(status_code=403, detail="cross-site request rejected")


async def get_current_auth(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_async_session)],
    api_key: Annotated[Optional[str], Security(api_key_header)] = None,
) -> ApiAuthResult:
    """Combined auth dependency - accepts an API key or a Flask session cookie.

    Tries the API key first, then the Flask session cookie.

    Returns:
        ApiAuthResult with authentication details

    Raises:
        HTTPException: 401 if no authentication method succeeds
    """
    # Try API key first (M2M / agent authentication)
    if api_key:
        result = await verify_api_key(api_key, session)
        if result:
            return result

    # Try Flask session cookie
    # TODO: temporary, remove when Flask GUI is retired)
    flask_cookie = request.cookies.get("session")
    if flask_cookie:
        result = await verify_flask_session(flask_cookie, session)
        if result:
            # cookies ride along automatically, so this is the only CSRF-exposed auth path
            _reject_cross_site_cookie_write(request)
            return result

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_permission(major: str, minor: str, auth_dependency: Callable | None = None) -> Callable:
    """Factory function that creates a dependency requiring a specific permission.

    Args:
        major: The major permission category (e.g., "analysis")
        minor: The minor permission (e.g., "read")
        auth_dependency: The authentication dependency supplying the ApiAuthResult; defaults to
            this app's combined API-key/session get_current_auth. Other apps (aceapi_ai) pass
            their own so the same enforcement logic runs behind a different auth surface.

    Returns:
        A FastAPI dependency function that validates the permission.
    """
    if auth_dependency is None:
        auth_dependency = get_current_auth

    async def permission_dependency(
        auth: Annotated[ApiAuthResult, Security(auth_dependency)],
        session: Annotated[AsyncSession, Depends(get_async_session)],
    ) -> ApiAuthResult:
        await check_permission(session, auth, major, minor)
        return auth

    return permission_dependency


async def _permission_halves(session: AsyncSession, auth: ApiAuthResult, major: str, minor: str) -> tuple[bool, bool]:
    """(the account allows it, the key's scope allows it), session-only pairs aside.

    Effective permission is the intersection of the user's permissions and the key's scope.
    user_has_permission_async is unchanged, so group/user DENY is fully preserved; the key
    scope is a pure AND-narrowing on top. Config keys have no user to intersect with, so
    their scope decides alone (a None scope is the deprecated legacy bypass). Both halves are
    evaluated so that a refusal can name each one that fails."""
    account_allows = (
        auth.auth_type != API_AUTH_TYPE_USER
        or await user_has_permission_async(session, auth.auth_user_id, major, minor)
    )
    scope_allows = auth.key_scope is None or key_scope_allows(auth.key_scope, major, minor)
    return account_allows, scope_allows


async def check_permission(session: AsyncSession, auth: ApiAuthResult, major: str, minor: str) -> None:
    """Raise 403 unless the caller holds the permission. require_permission() for a route whose
    permission is only known once the request is read (a saved filter's screen, for instance).

    The 403 says which half refused, the account's grants or the key's scope, so its reader knows
    whether they can fix it themselves or need an administrator (_refusal_detail)."""

    if (major, minor) in SESSION_ONLY_PAIRS and auth.credential != API_CREDENTIAL_SESSION:
        logging.warning(
            f"api key '{auth.auth_name}' ({auth.auth_type}, key {auth.key_id}) can never hold "
            f"{major}.{minor}; only a GUI session can"
        )
        raise HTTPException(
            status_code=403, detail=f"{major}:{minor} is only available in the GUI, never to an API key")

    account_allows, scope_allows = await _permission_halves(session, auth, major, minor)
    if account_allows and scope_allows:
        return

    reasons = []
    if not account_allows:
        reasons.append(f"user {auth.auth_user_id} does not have permission {major}.{minor}")
    if not scope_allows:
        reasons.append(f"api key '{auth.auth_name}' ({auth.auth_type}) scope does not permit {major}.{minor}")
    logging.warning("; ".join(reasons))
    raise HTTPException(
        status_code=403, detail=await _refusal_detail(session, auth, f"{major}:{minor}", account_allows, scope_allows))


async def _refusal_detail(
    session: AsyncSession, auth: ApiAuthResult, permission: str, account_allows: bool, scope_allows: bool
) -> str:
    """A 403's detail: which half of the check refused, and who can change it."""
    if auth.auth_type == API_AUTH_TYPE_CONFIG:
        return (f"this API key's scope does not include {permission}; the key is defined in ACE's "
                "configuration, so an administrator has to change it")
    if not account_allows and scope_allows:
        return f"your account does not have {permission}; an administrator has to grant it"
    if not account_allows:
        return (f"your account does not have {permission}, and this API key's scope does not include it; "
                "an administrator has to grant it, and then it has to be added to the key")

    # only the key's scope is missing it; whether its owner can add it is user:self
    if await user_has_permission_async(session, auth.auth_user_id, "user", "self"):
        return (f"this API key's scope does not include {permission}, which your account has; "
                "you can add it to the key on the Preferences page")
    return (f"this API key's scope does not include {permission}, which your account has; "
            "an administrator has to add it to the key")


async def holds_permission(session: AsyncSession, auth: ApiAuthResult, major: str, minor: str) -> bool:
    """Whether the caller holds the permission, for a route whose answer depends on it rather than
    being refused without it. Not holding it is an answer, not a refusal, so nothing is logged."""
    if (major, minor) in SESSION_ONLY_PAIRS and auth.credential != API_CREDENTIAL_SESSION:
        return False
    account_allows, scope_allows = await _permission_halves(session, auth, major, minor)
    return account_allows and scope_allows


def require_screen_permission(screen_name: Callable[..., Awaitable[Optional[str]]]) -> Callable:
    """Factory for the gate on routes that act on a filter screen (saq/gui/filter_screens.py):
    saved filters, and the screen's descriptor and share-link encoding.

    A screen names the permission that reads its data, and its routes require that one, so which
    permission applies is only known from the request. screen_name is a dependency that resolves
    it (from a query or path parameter, or from the row a uuid names), returning None when it
    names no registered screen. Then the caller must hold the permission of at least one screen:
    the route answers the 404, but a credential that may use no filter screen at all (a scoped
    API key for another task) is refused here, like on every other gated route.
    """

    async def screen_permission_dependency(
        auth: Annotated[ApiAuthResult, Security(get_current_auth)],
        session: Annotated[AsyncSession, Depends(get_async_session)],
        name: Annotated[Optional[str], Depends(screen_name)],
    ) -> ApiAuthResult:
        screen = FILTER_SCREENS.get(name) if name else None
        if screen is not None:
            await check_permission(session, auth, *screen.permission)
            return auth

        for permission in sorted({s.permission for s in FILTER_SCREENS.values()}):
            if await holds_permission(session, auth, *permission):
                return auth

        raise HTTPException(status_code=403, detail="Permission denied")

    return screen_permission_dependency


async def screen_from_query(
    screen: Annotated[str, Query(max_length=32, description="the screen the saved filters belong to")] = ALERTS_SCREEN.name,
) -> Optional[str]:
    """The ?screen= of a request (default: the alert manage page)."""
    return screen


async def screen_from_path(screen: str) -> Optional[str]:
    """The {screen} of a request's path."""
    return screen


def require_self_service(auth_dependency: Callable | None = None, session_only: bool = False) -> Callable:
    """Factory for the gate on routes that act ONLY on the caller's own account or GUI state.

    Self-service routes are authorized by *being* the user (docs/USER_PREFERENCES.md): the user id
    comes from the auth result and never from the request, so there is no id to tamper with and no
    permission grant to check -- an analyst with no permissions at all still edits their own
    profile and preferences.

    What does still have to be enforced is the credential's scope. A scoped API key is issued for
    one narrow machine task and names the permissions it may use; "manage my owner's account" is
    not one of them and cannot be expressed as a (major, minor) pattern, so a scoped key is refused
    here. Credentials that carry no scope -- a key that inherits its owner's full permissions, and
    the GUI's session cookie -- pass. A config API key has no owner and therefore no "self" to act
    on, so it is refused too.

    Without this gate a self-service route is reachable by every authenticated credential whatever
    its scope, which is the hole the route-coverage test in tests/saq/test_permission_catalog.py
    exists to close.

    `session_only` also refuses the inheriting key, leaving only a logged-in GUI session. The
    routes that create or change the user's own API keys use it: were a key allowed to mint keys,
    a leaked one could leave behind new credentials that outlive its own revocation.
    """
    if auth_dependency is None:
        auth_dependency = get_current_auth

    async def self_service_dependency(
        auth: Annotated[ApiAuthResult, Security(auth_dependency)],
    ) -> ApiAuthResult:
        if auth.auth_user_id is None:
            logging.warning(
                f"'{auth.auth_name}' ({auth.auth_type}) is not a user; self-service route denied"
            )
            raise HTTPException(
                status_code=403, detail="this route acts on your own account, and this API key belongs to no user")

        if auth.key_scope is not None:
            logging.warning(
                f"api key '{auth.auth_name}' is scoped; self-service routes are outside any scope"
            )
            raise HTTPException(
                status_code=403, detail="this route acts on your own account, which no API key with a scope can do")

        if session_only and auth.credential != API_CREDENTIAL_SESSION:
            logging.warning(
                f"api key {auth.key_id} of '{auth.auth_name}' refused; this route needs a GUI session"
            )
            raise HTTPException(status_code=403, detail="this route is only available in the GUI, never to an API key")

        return auth

    return self_service_dependency
