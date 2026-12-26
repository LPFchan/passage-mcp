"""Browser vault routes. Identity and request-scoped store are supplied by the host."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import TypeVar

from mcp.server import MCPServer
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from typing_extensions import TypedDict

from .config import DEFAULT_ORIGIN
from .identity import Identity, decode_subject, header_values
from .store import (
    AgeStore,
    ConflictError,
    ForbiddenError,
    InternalError,
    InvalidNameError,
    ListedItem,
    NotFoundError,
    StoreError,
)

ORIGIN = DEFAULT_ORIGIN
MAX_BODY = 131_072
HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class MaskedItem(TypedDict):
    name: str
    added: int
    masked: str


class MaskedSecretGroup(TypedDict):
    folder: str
    items: list[MaskedItem]


class _RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EmptyRequest(_RequestModel):
    pass


class FolderRequest(_RequestModel):
    folder: str


class RenameFolderRequest(_RequestModel):
    folder: str
    new_name: str


class SearchRequest(_RequestModel):
    query: str


class ItemRequest(_RequestModel):
    folder: str
    item_name: str


class SecretValueRequest(_RequestModel):
    folder: str
    item_name: str
    value: str


class LoginRequest(_RequestModel):
    folder: str
    item_name: str
    username: str
    password: str


class RenameSecretRequest(_RequestModel):
    folder: str
    item_name: str
    new_name: str


class MoveSecretRequest(_RequestModel):
    folder: str
    item_name: str
    target_folder: str


_TModel = TypeVar("_TModel", bound=_RequestModel)

_ERROR_RESPONSES: tuple[tuple[type[StoreError], int, str], ...] = (
    (InternalError, 500, "Vault unavailable"),
    (NotFoundError, 404, "Folder or item not found"),
    (ForbiddenError, 403, "Access denied"),
    (ConflictError, 409, "Name already exists or folder is not empty"),
    (
        InvalidNameError,
        400,
        "Invalid name: use 1–200 characters without path separators, leading dots or control characters",
    ),
)


def _json(data: object, status: int = 200) -> JSONResponse:
    return JSONResponse(data, status_code=status, headers=HEADERS)


def _identity(request: Request) -> Identity | None:
    state = request.scope.get("state")
    if not isinstance(state, Mapping):
        return None
    identity = state.get("passage_identity")
    if isinstance(identity, Identity) and identity.sub:
        return identity
    return None


async def _payload(request: Request) -> dict[str, object]:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise ValueError("Expected application/json")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY:
            raise OverflowError
    data: object = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def _error_response(exc: StoreError) -> JSONResponse:
    status, message = 400, "Unable to complete operation"
    for cls, code, safe in _ERROR_RESPONSES:
        if isinstance(exc, cls):
            status, message = code, safe
            break
    return _json({"error": message}, status)


def register_routes(
    mcp_server: MCPServer,
    get_store: Callable[[], Awaitable[AgeStore]],
    *,
    origin: str | Callable[[], str] = ORIGIN,
) -> None:
    """Register once; get_store() must lazily resolve the current authenticated request."""
    decrypt_limit = 4
    decrypt_slots = asyncio.Semaphore(decrypt_limit)

    async def masked_item(store: AgeStore, folder: str, item: ListedItem) -> MaskedItem | None:
        async with decrypt_slots:
            try:
                record = await store.get_login(folder, item["name"])
            except NotFoundError:
                return None
            value = record["password"]
            return {
                "name": item["name"],
                "added": item["added"],
                "masked": "••••" + (value[-4:] if len(value) > 4 else ""),
            }

    async def list_masked_secrets(store: AgeStore, payload: FolderRequest) -> list[MaskedSecretGroup]:
        groups = await store.list_secrets(payload.folder)
        masked_groups: list[MaskedSecretGroup] = []
        for group in groups:
            items = group["items"]
            masked_items: list[MaskedItem] = []
            for offset in range(0, len(items), decrypt_limit):
                # Queue at most one batch, letting other requests
                # acquire slots before this listing's next batch.
                # Drain the batch on errors; no orphaned reads.
                batch = await asyncio.gather(
                    *(masked_item(store, group["folder"], item) for item in items[offset : offset + decrypt_limit]),
                    return_exceptions=True,
                )
                for entry in batch:
                    if isinstance(entry, BaseException):
                        raise entry
                    if entry is not None:
                        masked_items.append(entry)
            masked_groups.append({"folder": group["folder"], "items": masked_items})
        return masked_groups

    @mcp_server.custom_route("/", methods=["GET"], include_in_schema=False)
    async def index(request: Request) -> Response:
        del request
        return RedirectResponse("https://auth.lost.plus/#passage", status_code=308, headers=HEADERS)

    @mcp_server.custom_route("/api/session", methods=["GET"], include_in_schema=False)
    async def session(request: Request) -> Response:
        identity = _identity(request)
        if identity is None:
            return _json({"error": "Sign in required"}, 401)
        return _json(identity.to_dict(), 200)

    def add_operation(
        path: str,
        model: type[_TModel],
        execute: Callable[[AgeStore, _TModel], Awaitable[object]],
    ) -> None:
        async def handle(request: Request) -> Response:
            identity = _identity(request)
            if identity is None:
                return _json({"error": "Sign in required"}, 401)
            headers = header_values(request.scope.get("headers", []))
            if decode_subject(headers.get("x-passage-subject")) != identity.sub:
                return _json({"error": "Session subject mismatch"}, 403)
            expected_origin = origin() if callable(origin) else origin
            if request.headers.get("origin") != expected_origin:
                return _json({"error": "Invalid request origin"}, 403)
            try:
                raw_data = await _payload(request)
                parsed = model.model_validate(raw_data)
                store = await get_store()
                result = await execute(store, parsed)
                return _json({"data": result})
            except OverflowError:
                return _json({"error": "Request too large"}, 413)
            except (ValidationError, ValueError, UnicodeError, RecursionError):
                return _json({"error": "Invalid JSON request"}, 400)
            except StoreError as exc:
                return _error_response(exc)
            except Exception:
                return _json({"error": "Vault unavailable"}, 500)

        mcp_server.custom_route(path, methods=["POST"], include_in_schema=False)(handle)

    add_operation("/api/folders/list", EmptyRequest, lambda s, _p: s.list_folders())
    add_operation("/api/folders/create", FolderRequest, lambda s, p: s.add_folder(p.folder))
    add_operation("/api/folders/delete", FolderRequest, lambda s, p: s.delete_folder(p.folder))
    add_operation("/api/folders/rename", RenameFolderRequest, lambda s, p: s.rename_folder(p.folder, p.new_name))
    add_operation("/api/secrets/list", FolderRequest, list_masked_secrets)
    add_operation("/api/secrets/search", SearchRequest, lambda s, p: s.search_secrets(p.query))
    add_operation("/api/secrets/read", ItemRequest, lambda s, p: s.get_login(p.folder, p.item_name))
    add_operation("/api/secrets/create", SecretValueRequest, lambda s, p: s.add_secret(p.folder, p.item_name, p.value))
    add_operation(
        "/api/logins/create",
        LoginRequest,
        lambda s, p: s.add_login(p.folder, p.item_name, p.username, p.password),
    )
    add_operation("/api/secrets/update", SecretValueRequest, lambda s, p: s.edit_secret(p.folder, p.item_name, p.value))
    add_operation("/api/secrets/delete", ItemRequest, lambda s, p: s.delete_secret(p.folder, p.item_name))
    add_operation(
        "/api/secrets/rename",
        RenameSecretRequest,
        lambda s, p: s.rename_secret(p.folder, p.item_name, p.new_name),
    )
    add_operation(
        "/api/secrets/move",
        MoveSecretRequest,
        lambda s, p: s.move_secret(p.folder, p.item_name, p.target_folder),
    )
    add_operation("/api/trash/list", EmptyRequest, lambda s, _p: s.list_trash())
    add_operation("/api/trash/recover", ItemRequest, lambda s, p: s.recover_secret(p.folder, p.item_name))
    add_operation("/api/trash/empty", EmptyRequest, lambda s, _p: s.empty_trash())
