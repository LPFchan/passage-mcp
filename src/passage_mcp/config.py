from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

# Defaults match passage's own, so a laptop with an existing passage setup
# works in stdio mode with no config at all.
DEFAULT_STORE_DIR = "~/.passage/store"
DEFAULT_IDENTITY_FILE = "~/.passage/identities"
DEFAULT_TENANTS_DIR = "/var/lib/passage-mcp/tenants"
DEFAULT_TENANT_KEYS_DIR = "/var/lib/passage-mcp/tenant-keys"
DEFAULT_ORIGIN = "https://passage.lost.plus"


def _expand(value: str) -> Path:
    return Path(os.path.expanduser(os.path.expandvars(value)))


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


@dataclass(slots=True)
class Config:
    store_dir: Path
    identity_file: Path
    legacy_owner_sub: str | None = None
    tenants_dir: Path = Path(DEFAULT_TENANTS_DIR)
    tenant_keys_dir: Path = Path(DEFAULT_TENANT_KEYS_DIR)
    origin: str = DEFAULT_ORIGIN

    @classmethod
    def from_path(cls, path: str) -> Config:
        expanded = _expand(path)
        data: dict[str, object] = {}
        if expanded.exists():
            try:
                loaded = json.loads(expanded.read_text())
            except (OSError, json.JSONDecodeError) as e:
                raise SystemExit(f"Cannot read config: {e}") from e
            if not isinstance(loaded, dict):
                raise SystemExit("Cannot read config: expected a JSON object")
            data = loaded
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Config:
        store_dir = os.environ.get("SECRETS_STORE_DIR") or _optional_str(data.get("store_dir")) or DEFAULT_STORE_DIR
        identity_file = (
            os.environ.get("AGE_IDENTITY_FILE") or _optional_str(data.get("identity_file")) or DEFAULT_IDENTITY_FILE
        )
        legacy_owner_sub = os.environ.get("LEGACY_OWNER_SUB") or _optional_str(data.get("legacy_owner_sub"))
        tenants_dir = os.environ.get("TENANTS_DIR") or _optional_str(data.get("tenants_dir")) or DEFAULT_TENANTS_DIR
        tenant_keys_dir = (
            os.environ.get("TENANT_KEYS_DIR") or _optional_str(data.get("tenant_keys_dir")) or DEFAULT_TENANT_KEYS_DIR
        )
        origin = os.environ.get("PASSAGE_ORIGIN") or _optional_str(data.get("origin")) or DEFAULT_ORIGIN

        return cls(
            store_dir=_expand(store_dir),
            identity_file=_expand(identity_file),
            legacy_owner_sub=legacy_owner_sub,
            tenants_dir=_expand(tenants_dir),
            tenant_keys_dir=_expand(tenant_keys_dir),
            origin=origin,
        )
