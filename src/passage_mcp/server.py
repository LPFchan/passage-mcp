from __future__ import annotations

import argparse
import contextlib
import logging
import os
import sys
from collections.abc import AsyncIterator, Callable
from contextvars import ContextVar
from dataclasses import dataclass

import uvicorn
from mcp.server import CacheHint, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import DEFAULT_ORIGIN, Config
from .identity import Identity, header_values, identity_from
from .store import (
    AgeStore,
    FolderEntry,
    InternalError,
    LoginRecord,
    OkResult,
    SearchResult,
    SecretGroup,
    TrashEntry,
)
from .tenancy import TenantManager
from .web import register_routes

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
_UNAUTH_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


@dataclass(slots=True)
class _RequestContext:
    identity: Identity
    store: AgeStore | None = None


_request_context: ContextVar[_RequestContext | None] = ContextVar("passage_request", default=None)


class _AppState:
    def __init__(self, *, http: bool = False) -> None:
        self.http = http
        self.client: AgeStore | None = None
        self.tenants: TenantManager | None = None
        self.origin: str = DEFAULT_ORIGIN

    async def get_store(self) -> AgeStore:
        if self.http:
            ctx = _request_context.get()
            if ctx is None:
                raise InternalError("No request vault selected")
            if ctx.store is None:
                if self.tenants is None:
                    raise InternalError("Tenant manager not initialized")
                ctx.store = await self.tenants.get_store(ctx.identity.sub)
            return ctx.store
        if self.client is None:
            raise InternalError("Server not initialized")
        return self.client


def _setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        stream=sys.stderr,
    )
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("uvicorn").setLevel(logging.WARNING)


# -- request identity ------------------------------------------------------


class _IdentityMiddleware:
    def __init__(self, app: ASGIApp, state: _AppState) -> None:
        self.app = app
        self.state = state

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # This listener is reachable only through the gateway's loopback port.
        if scope["path"] == "/healthz" and scope["method"] == "GET":
            await self.app(scope, receive, send)
            return
        headers = header_values(scope.get("headers", []))
        identity = identity_from(headers)
        if identity is None:
            response = JSONResponse(
                {"error": "Gateway identity missing or malformed"},
                status_code=401,
                headers=_UNAUTH_HEADERS,
            )
            await response(scope, receive, send)
            return
        scope.setdefault("state", {})["passage_identity"] = identity
        token = _request_context.set(_RequestContext(identity=identity))
        try:
            await self.app(scope, receive, send)
        finally:
            _request_context.reset(token)


# -- lifespan --------------------------------------------------------------


def _build_lifespan(
    config_path: str,
    state: _AppState,
) -> Callable[[MCPServer], contextlib.AbstractAsyncContextManager[None]]:
    @contextlib.asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[None]:
        logger = logging.getLogger(__name__)
        logger.info("Loading config from %s", config_path)

        config = Config.from_path(config_path)
        logger.info("Store %s, identity %s", config.store_dir, config.identity_file)

        state.origin = config.origin
        client = AgeStore(config)
        state.client = client
        try:
            if state.http:
                state.tenants = TenantManager(config, client)
            await client.validate()
            logger.info("Startup validation passed")
            yield
        finally:
            if state.client is not None:
                await state.client.close()
                state.client = None
            state.tenants = None

    return lifespan


# -- tools ----------------------------------------------------------------


def _register_tools(mcp_server: MCPServer, state: _AppState) -> None:
    @mcp_server.tool()
    async def get_secret(folder: str, item_name: str) -> str:
        """Retrieve a secret value from the encrypted store."""
        return await (await state.get_store()).get_secret(folder, item_name)

    @mcp_server.tool()
    async def get_login(folder: str, item_name: str) -> LoginRecord:
        """Retrieve a full login entry (username and password) from the encrypted store."""
        return await (await state.get_store()).get_login(folder, item_name)

    @mcp_server.tool()
    async def list_secrets(folder: str | None = None) -> list[SecretGroup]:
        """List available secret names (never the values themselves)."""
        return await (await state.get_store()).list_secrets(folder)

    @mcp_server.tool()
    async def add_secret(folder: str, item_name: str, value: str) -> OkResult:
        """Add a new secret to a folder. The folder must already exist."""
        await (await state.get_store()).add_secret(folder, item_name, value)
        return {"ok": True}

    @mcp_server.tool()
    async def add_login(folder: str, item_name: str, username: str, password: str) -> OkResult:
        """Add a new login entry (username + password) to a folder."""
        await (await state.get_store()).add_login(folder, item_name, username, password)
        return {"ok": True}

    @mcp_server.tool()
    async def edit_secret(folder: str, item_name: str, value: str) -> OkResult:
        """Update an existing secret's value."""
        await (await state.get_store()).edit_secret(folder, item_name, value)
        return {"ok": True}

    @mcp_server.tool()
    async def delete_secret(folder: str, item_name: str) -> OkResult:
        """Soft-delete a secret (moves it to trash; recover with recover_secret)."""
        await (await state.get_store()).delete_secret(folder, item_name)
        return {"ok": True}

    @mcp_server.tool()
    async def recover_secret(folder: str, item_name: str) -> OkResult:
        """Recover a soft-deleted secret from trash."""
        await (await state.get_store()).recover_secret(folder, item_name)
        return {"ok": True}

    @mcp_server.tool()
    async def add_folder(folder: str) -> OkResult:
        """Create a new folder for organizing secrets."""
        await (await state.get_store()).add_folder(folder)
        return {"ok": True}

    @mcp_server.tool()
    async def delete_folder(folder: str) -> OkResult:
        """Delete an empty folder."""
        await (await state.get_store()).delete_folder(folder)
        return {"ok": True}

    @mcp_server.tool()
    async def list_trash() -> list[TrashEntry]:
        """List soft-deleted secrets currently in trash."""
        return await (await state.get_store()).list_trash()

    @mcp_server.tool()
    async def move_secret(folder: str, item_name: str, target_folder: str) -> OkResult:
        """Move a secret to a different folder."""
        await (await state.get_store()).move_secret(folder, item_name, target_folder)
        return {"ok": True}

    @mcp_server.tool()
    async def rename_secret(folder: str, item_name: str, new_name: str) -> OkResult:
        """Rename a secret (keeps the same value and folder)."""
        await (await state.get_store()).rename_secret(folder, item_name, new_name)
        return {"ok": True}

    @mcp_server.tool()
    async def list_folders() -> list[FolderEntry]:
        """List all folders."""
        return await (await state.get_store()).list_folders()

    @mcp_server.tool()
    async def rename_folder(folder: str, new_name: str) -> OkResult:
        """Rename a folder."""
        await (await state.get_store()).rename_folder(folder, new_name)
        return {"ok": True}

    @mcp_server.tool()
    async def empty_trash() -> OkResult:
        """Permanently delete all soft-deleted items in trash."""
        await (await state.get_store()).empty_trash()
        return {"ok": True}

    @mcp_server.tool()
    async def search_secrets(query: str) -> list[SearchResult]:
        """Search secrets by name across all folders. Returns folder + item_name for each match."""
        return await (await state.get_store()).search_secrets(query)


# -- routes ----------------------------------------------------------------


def _register_routes(mcp_server: MCPServer, state: _AppState) -> None:
    register_routes(mcp_server, state.get_store, origin=lambda: state.origin)

    @mcp_server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def health_route(request: Request) -> JSONResponse:
        del request
        return JSONResponse({"ok": True})


# -- transport security ----------------------------------------------------


def _build_transport_security() -> TransportSecuritySettings:
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


# -- main -----------------------------------------------------------------


def _build_app(mcp_server: MCPServer, config_path: str, state: _AppState) -> _IdentityMiddleware:
    inner = mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        host=os.environ.get("HOST", "127.0.0.1"),
        transport_security=_build_transport_security(),
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with _build_lifespan(config_path, state)(mcp_server), inner.router.lifespan_context(inner):
            yield

    wrapper = Starlette(routes=inner.routes, lifespan=lifespan)
    return _IdentityMiddleware(wrapper, state)


def main() -> None:
    parser = argparse.ArgumentParser(prog="passage-mcp-server")
    parser.add_argument("--config", required=True, help="Path to config.json")
    parser.add_argument("--stdio", action="store_true", help="Run in stdio mode (default: HTTP+SSE)")
    args = parser.parse_args()

    _setup_logging()

    state = _AppState(http=not args.stdio)
    mcp = MCPServer(
        "passage",
        lifespan=_build_lifespan(args.config, state) if args.stdio else None,
        version="0.2.0",
        cache_hints={
            "server/discover": CacheHint(ttl_ms=300_000, scope="public"),
            "tools/list": CacheHint(ttl_ms=300_000, scope="private"),
        },
    )

    _register_tools(mcp, state)
    if not args.stdio:
        _register_routes(mcp, state)

    if args.stdio:
        try:
            mcp.run(transport="stdio")
        except SystemExit:
            raise
        except Exception as e:
            logging.getLogger(__name__).error("Server failed: %s", e)
            sys.exit(1)
        return

    app = _build_app(mcp, args.config, state)

    uvicorn.run(
        app,
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        forwarded_allow_ips="*",
        proxy_headers=True,
    )


if __name__ == "__main__":
    main()
