"""Private subject-keyed passage stores. Disk state is authoritative.

Only the configured immutable owner subject uses the existing store. New vaults
use SHA-256 subject names and independent keys outside the ciphertext tree.
Provisioning is serialized across processes with flock, and committed by atomic
rename. A crash may leave an unused key or staging directory, never a replaced
identity. Service-owned private directories must not be writable by other users.

Verified tenant stores are cached only while the vault root, key file, and
recipients file on disk match their verified cryptographic fingerprint, so
external key or recipient tampering is detected immediately without spawning
``age-keygen -y`` on every request.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .store import RECIPIENTS_FILE, AgeStore, InternalError, read_recipients, recipients_match, safe_path

_MAX_CACHED_TENANTS = 512


def _safe(path: Path) -> Path:
    return safe_path(path, error_cls=InternalError)


@dataclass(frozen=True, slots=True)
class _TenantFingerprint:
    root_dev: int
    root_ino: int
    key_sha256: bytes
    recipients_sha256: bytes


def _file_sha256(path: Path) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
    except BaseException:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as handle:
            return hashlib.sha256(handle.read()).digest()
    except OSError:
        return None


def _snapshot(root: Path, key: Path) -> _TenantFingerprint | None:
    recipients = root / RECIPIENTS_FILE
    _safe(root)
    _safe(key)
    _safe(recipients)
    try:
        root_stat = os.lstat(root)
    except OSError:
        return None
    if not stat.S_ISDIR(root_stat.st_mode):
        return None
    key_digest = _file_sha256(key)
    recipients_digest = _file_sha256(recipients)
    if key_digest is None or recipients_digest is None:
        return None
    return _TenantFingerprint(
        root_dev=root_stat.st_dev,
        root_ino=root_stat.st_ino,
        key_sha256=key_digest,
        recipients_sha256=recipients_digest,
    )


def _publish_key(key: Path) -> None:
    # Capture key material without exposing it in subprocess errors or logs.
    try:
        generated = subprocess.run(["age-keygen"], check=True, capture_output=True).stdout
    except subprocess.CalledProcessError:
        raise InternalError("Tenant key generation failed") from None
    fd, temporary = tempfile.mkstemp(prefix=".key-", dir=key.parent)
    stage = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(generated)
            output.flush()
            os.fsync(output.fileno())
        # Unlike rename, link refuses to overwrite an existing identity.
        os.link(stage, key)
    finally:
        stage.unlink()
    dirfd = os.open(key.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


class TenantManager:
    def __init__(self, config: Config, owner: AgeStore) -> None:
        if not isinstance(config.legacy_owner_sub, str) or not config.legacy_owner_sub:
            raise InternalError("HTTP requires explicit legacy_owner_sub / LEGACY_OWNER_SUB")
        self.config = config
        self.owner = owner
        roots = [_safe(p) for p in (config.store_dir, config.tenants_dir, config.tenant_keys_dir)]
        identity = _safe(config.identity_file)
        if any(a == b or a in b.parents or b in a.parents for i, a in enumerate(roots) for b in roots[i + 1 :]):
            raise InternalError("Legacy store, tenant stores, and tenant keys must be separate trees")
        if any(identity == root or root in identity.parents for root in roots):
            raise InternalError("Legacy identity must be outside vault and tenant trees")
        for root in roots[1:]:
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(root, 0o700)
        self._locks = [asyncio.Lock() for _ in range(64)]
        self._verified: dict[str, tuple[_TenantFingerprint, AgeStore]] = {}

    def _provision_and_snapshot(self, name: str) -> tuple[Config, _TenantFingerprint | None]:
        root = _safe(self.config.tenants_dir / name)
        key = _safe(self.config.tenant_keys_dir / (name + ".key"))
        lockpath = _safe(self.config.tenant_keys_dir / (name + ".lock"))
        fd = os.open(lockpath, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _safe(root)
            _safe(key)
            recipients_path = root / RECIPIENTS_FILE
            if root.exists():
                if not root.is_dir() or not key.is_file():
                    raise InternalError("Incomplete tenant vault; operator repair required")
                _safe(recipients_path)
                if not recipients_path.is_file():
                    raise InternalError("Tenant recipients missing; operator repair required")
            else:
                if not key.exists():
                    _publish_key(key)
            try:
                pub = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True).stdout
            except subprocess.CalledProcessError:
                raise InternalError("Invalid tenant key; operator repair required") from None
            if root.exists():
                try:
                    recipients = read_recipients(recipients_path)
                except (OSError, UnicodeError):
                    raise InternalError("Invalid tenant recipients; operator repair required") from None
                if not recipients_match(pub.decode(), recipients):
                    raise InternalError("Tenant key does not match recipients; operator repair required")
            else:
                stage = Path(tempfile.mkdtemp(prefix=".provision-", dir=self.config.tenants_dir))
                try:
                    staged_recipients = stage / RECIPIENTS_FILE
                    staged_recipients.write_bytes(pub)
                    staged_recipients.chmod(0o600)
                    os.rename(stage, root)
                finally:
                    if stage.exists():
                        shutil.rmtree(stage)
            fingerprint = _snapshot(root, key)
        return Config(store_dir=root, identity_file=key), fingerprint

    def _provision(self, name: str) -> Config:
        config, _ = self._provision_and_snapshot(name)
        return config

    async def get_store(self, sub: str) -> AgeStore:
        if sub == self.config.legacy_owner_sub:
            return self.owner
        name = hashlib.sha256(sub.encode("utf-8")).hexdigest()
        root = self.config.tenants_dir / name
        key = self.config.tenant_keys_dir / (name + ".key")

        cached = self._verified.get(name)
        if cached is not None:
            expected_fp, cached_store = cached
            if await asyncio.to_thread(_snapshot, root, key) == expected_fp:
                return cached_store

        lock = self._locks[int(name[:8], 16) % len(self._locks)]
        async with lock:
            cached = self._verified.get(name)
            if cached is not None:
                expected_fp, cached_store = cached
                if await asyncio.to_thread(_snapshot, root, key) == expected_fp:
                    return cached_store
            self._verified.pop(name, None)
            config, fingerprint = await asyncio.to_thread(self._provision_and_snapshot, name)
            store = AgeStore(config, lock=lock)
            if fingerprint is not None:
                if len(self._verified) >= _MAX_CACHED_TENANTS:
                    self._verified.pop(next(iter(self._verified)))
                self._verified[name] = (fingerprint, store)
            return store
