#!/usr/bin/env python3
"""BV2-ENT-07 & BV2-ENT-08: CCR-6 Tier-3 sandbox probe spec & Tier-5 NVMe CAS cache index.

Pure stdlib, zero background threads/daemons (`CCR-5`: 0 B idle residual),
default-off opt-in (`default_enabled = False`), `net.none`, argv-only (never `shell=True`).

Controls:
  - BV2-ENT-07 (`build_tier3_probe_spec`): Generates hermetic argv-only runtime
    shape-probe specs for Bubblewrap (Linux), Podman/OCI, and Windows AppContainer
    (Job Object limits). Hard caps: timeout <= 2.0 s, memory <= 256 MiB, output <= 1 MiB.
  - BV2-ENT-08 (`Tier5CasIndex`): Content-addressed local NVMe cache index for
    lazy runtime caches (`uv`, `pnpm`, `mise`, `oci`, `wasi`) enforcing:
      * lowercase 64-hex SHA-256 keys (no path traversal, CWE-22)
      * hard disk cap with deterministic LRU eviction (respecting pinned items)
      * `FLM-05` minimum free OS RAM floor (`1 GiB = 1_073_741_824` bytes)
      * uncompressed NVMe TBW write-flow accounting (`DRV-13`)
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

DEFAULT_ENABLED = False
MAX_PROBE_TIMEOUT_S = 2.0
MAX_PROBE_MEMORY_MIB = 256
MAX_PROBE_OUTPUT_BYTES = 1024 * 1024
MIN_FREE_OS_RAM_BYTES = 1024 * 1024 * 1024  # FLM-05: 1 GiB free OS RAM floor

VALID_SANDBOX_BACKENDS = frozenset({"bubblewrap", "podman", "appcontainer"})
VALID_CACHE_ECOSYSTEMS = frozenset({"uv", "pnpm", "mise", "oci", "wasi"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
OCI_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/\-:@]{0,200}\Z")
SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\x00]")


def _check_safe_argv(argv: Any) -> list[str]:
    if not isinstance(argv, list) or not argv or len(argv) > 32:
        raise ValueError("probe_argv must be a non-empty list of <= 32 strings")
    out: list[str] = []
    for tok in argv:
        if not isinstance(tok, str) or not tok or len(tok) > 512:
            raise ValueError(f"invalid argv token: {tok!r}")
        if SHELL_META_RE.search(tok):
            raise ValueError(f"CCR-6: shell metacharacter or control char rejected in argv: {tok!r}")
        out.append(tok)
    return out


def _check_ro_mount(mount_path: Any) -> str:
    if not isinstance(mount_path, str) or not mount_path or "\x00" in mount_path or "\n" in mount_path or "\r" in mount_path:
        raise ValueError(f"invalid mount path: {mount_path!r}")
    if ".." in Path(mount_path).parts:
        raise ValueError(f"CWE-22: parent traversal rejected in mount path: {mount_path!r}")
    if ":" in mount_path and not (len(mount_path) >= 3 and mount_path[1] == ":" and mount_path[2] in ("\\", "/")):
        raise ValueError(f"invalid mount path separator in {mount_path!r}")
    return mount_path


def build_tier3_probe_spec(
    backend: str,
    probe_argv: list[str],
    *,
    ro_mounts: list[str] | None = None,
    oci_image: str | None = None,
    timeout_s: float = 2.0,
    memory_mib: int = 256,
    max_output_bytes: int = 262_144,
    opt_in: bool = DEFAULT_ENABLED,
) -> dict[str, Any]:
    """Build a fail-closed `CCR-6` Tier-3 runtime shape-probe specification.

    Refuses to return an executable spec unless `opt_in=True` (`default_enabled=False`).
    """
    if opt_in is not True:
        raise ValueError("BV2-ENT-07: Tier-3 runtime shape-probe is default_enabled=False; explicit opt_in=True required")
    if backend not in VALID_SANDBOX_BACKENDS:
        raise ValueError(f"unsupported Tier-3 sandbox backend: {backend!r}")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not (0.05 <= float(timeout_s) <= MAX_PROBE_TIMEOUT_S):
        raise ValueError(f"timeout_s must be in 0.05..{MAX_PROBE_TIMEOUT_S}, got {timeout_s!r}")
    if isinstance(memory_mib, bool) or not isinstance(memory_mib, int) or not (16 <= memory_mib <= MAX_PROBE_MEMORY_MIB):
        raise ValueError(f"memory_mib must be int in 16..{MAX_PROBE_MEMORY_MIB}, got {memory_mib!r}")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not (1024 <= max_output_bytes <= MAX_PROBE_OUTPUT_BYTES):
        raise ValueError(f"max_output_bytes must be int in 1024..{MAX_PROBE_OUTPUT_BYTES}, got {max_output_bytes!r}")

    safe_argv = _check_safe_argv(probe_argv)
    safe_mounts = [_check_ro_mount(m) for m in (ro_mounts or [])]
    if len(safe_mounts) > 8:
        raise ValueError("at most 8 read-only mounts allowed")

    if backend == "bubblewrap":
        cmd: list[str] = [
            "bwrap",
            "--unshare-all",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv", "LC_ALL", "C",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--ro-bind", "/usr", "/usr",
        ]
        for idx, m in enumerate(safe_mounts):
            cmd.extend(["--ro-bind", m, f"/mnt/ro{idx}"])
        cmd.append("--")
        cmd.extend(safe_argv)
        spec_extra: dict[str, Any] = {"rlimit_as_bytes": memory_mib * 1024 * 1024}
    elif backend == "podman":
        if not isinstance(oci_image, str) or not OCI_IMAGE_RE.fullmatch(oci_image) or "@sha256:" not in oci_image:
            raise ValueError("podman backend requires digest-pinned oci_image containing '@sha256:'")
        cmd = [
            "podman",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--cpus=1",
            f"--memory={memory_mib}m",
            "--user=65534:65534",
        ]
        for idx, m in enumerate(safe_mounts):
            cmd.extend(["--volume", f"{m}:/mnt/ro{idx}:ro"])
        cmd.append(oci_image)
        cmd.extend(safe_argv)
        spec_extra = {"oci_image": oci_image}
    else:
        # Windows AppContainer + Job Object spec (argv-only helper contract).
        cmd = ["bv2-appcontainer-runner"]
        cmd.extend([f"--timeout-ms={int(round(timeout_s * 1000))}", f"--memory-mib={memory_mib}", "--network=none", "--"])
        cmd.extend(safe_argv)
        spec_extra = {
            "appcontainer_capabilities": [],
            "job_object": {
                "process_memory_limit_bytes": memory_mib * 1024 * 1024,
                "active_process_limit": 8,
                "kill_on_job_close": True,
                "ui_restrictions_clipboard_disabled": True,
            },
            "ro_mounts": safe_mounts,
        }

    return {
        "schema": "bloodv2.tier3-probe-spec.v1",
        "backend": backend,
        "default_enabled": DEFAULT_ENABLED,
        "opt_in": True,
        "network": "net.none",
        "shell": False,
        "host_install_scripts": False,
        "timeout_s": float(timeout_s),
        "memory_mib": memory_mib,
        "max_output_bytes": max_output_bytes,
        "env_allowlist": ["LC_ALL"],
        "argv": cmd,
        **spec_extra,
    }


def query_free_os_ram_bytes() -> int:
    """Read current free physical OS RAM using stdlib (`FLM-05`)."""
    if sys.platform == "win32":
        class _MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = _MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return int(stat.ullAvailPhys)
        raise RuntimeError("GlobalMemoryStatusEx failed")
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                kb = int(line.split()[1])
                return kb * 1024
    raise RuntimeError("unable to determine free OS RAM")


class Tier5CasIndex:
    """Content-addressed uncompressed local NVMe CAS index with LRU eviction & FLM-05 guard."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        max_bytes: int,
        min_free_os_ram_bytes: int = MIN_FREE_OS_RAM_BYTES,
        daily_tbw_budget_bytes: int = 20 * 1024 * 1024 * 1024,
        free_ram_fn: Callable[[], int] = query_free_os_ram_bytes,
    ) -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if min_free_os_ram_bytes < MIN_FREE_OS_RAM_BYTES:
            raise ValueError(f"FLM-05: min_free_os_ram_bytes cannot be lowered below {MIN_FREE_OS_RAM_BYTES}")
        if cache_dir.is_symlink():
            raise ValueError("CWE-59: refusing symlink cache_dir")
        self.cache_dir = cache_dir.resolve()
        self.blobs_dir = self.cache_dir / "blobs"
        self.index_path = self.cache_dir / "index.json"
        self.max_bytes = max_bytes
        self.min_free_os_ram_bytes = min_free_os_ram_bytes
        self.daily_tbw_budget_bytes = daily_tbw_budget_bytes
        self._free_ram_fn = free_ram_fn
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self._clock = 0
        self._bytes_written_total = 0
        self._entries: dict[str, dict[str, Any]] = {}
        if self.index_path.exists():
            self._load()

    def _load(self) -> None:
        if self.index_path.is_symlink():
            raise ValueError("CWE-59: refusing symlink index.json")
        data = json.loads(self.index_path.read_text(encoding="utf-8"))
        if data.get("schema") != "bloodv2.tier5-cas.v1":
            raise ValueError("unexpected Tier-5 CAS index schema")
        self._clock = int(data.get("clock", 0))
        self._bytes_written_total = int(data.get("bytes_written_total", 0))
        entries = data.get("entries", {})
        if not isinstance(entries, dict):
            raise ValueError("corrupt CAS entries map")
        self._entries = entries

    def save(self) -> None:
        payload = json.dumps(
            {
                "schema": "bloodv2.tier5-cas.v1",
                "max_bytes": self.max_bytes,
                "clock": self._clock,
                "bytes_written_total": self._bytes_written_total,
                "entries": self._entries,
            },
            sort_keys=True,
            indent=2,
        )
        fd, tmp_name = tempfile.mkstemp(dir=self.cache_dir, prefix=".idx_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload + "\n")
            os.replace(tmp_name, self.index_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def _blob_path(self, sha256_hex: str) -> Path:
        if not isinstance(sha256_hex, str) or not HEX64_RE.fullmatch(sha256_hex):
            raise ValueError(f"invalid SHA-256 CAS key: {sha256_hex!r}")
        p = self.blobs_dir / sha256_hex[:2] / sha256_hex
        if p.is_symlink():
            raise ValueError("CWE-59: refusing symlink blob path")
        return p

    def total_bytes(self) -> int:
        return sum(int(e["size_bytes"]) for e in self._entries.values())

    def put_bytes(
        self,
        ecosystem: str,
        payload: bytes,
        *,
        pinned: bool = False,
        label: str = "",
    ) -> dict[str, Any]:
        """Store an uncompressed CAS blob after checking FLM-05 RAM floor, TBW budget & disk cap."""
        if ecosystem not in VALID_CACHE_ECOSYSTEMS:
            raise ValueError(f"unsupported Tier-5 ecosystem: {ecosystem!r}")
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError("payload must be bytes")
        free_ram = self._free_ram_fn()
        if free_ram < self.min_free_os_ram_bytes:
            raise MemoryError(
                f"FLM-05: free OS RAM ({free_ram} B) below 1 GiB floor ({self.min_free_os_ram_bytes} B)"
            )

        data = bytes(payload)
        size = len(data)
        if size > self.max_bytes:
            raise ValueError(f"blob size {size} exceeds cache max_bytes {self.max_bytes}")

        digest = hashlib.sha256(data).hexdigest()
        self._clock += 1

        if digest in self._entries:
            entry = self._entries[digest]
            entry["last_access_tick"] = self._clock
            entry["pinned"] = bool(entry.get("pinned", False) or pinned)
            self.save()
            return {"sha256": digest, "cache_hit": True, "evicted": [], "size_bytes": size}

        if self._bytes_written_total + size > self.daily_tbw_budget_bytes:
            raise RuntimeError(
                f"DRV-13: daily NVMe TBW write budget exceeded ({self._bytes_written_total + size} > {self.daily_tbw_budget_bytes})"
            )

        evicted = self._evict_for(size)
        blob_path = self._blob_path(digest)
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=blob_path.parent, prefix=".blob_", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, blob_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

        self._bytes_written_total += size
        self._entries[digest] = {
            "ecosystem": ecosystem,
            "size_bytes": size,
            "last_access_tick": self._clock,
            "pinned": bool(pinned),
            "label": str(label)[:128],
            "compressed": False,
        }
        self.save()
        return {"sha256": digest, "cache_hit": False, "evicted": evicted, "size_bytes": size}

    def get_bytes(self, sha256_hex: str) -> bytes | None:
        blob_path = self._blob_path(sha256_hex)
        if sha256_hex not in self._entries:
            return None
        if not blob_path.exists():
            return None
        data = blob_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256_hex:
            raise ValueError(f"CAS integrity mismatch for {sha256_hex}")
        self._clock += 1
        self._entries[sha256_hex]["last_access_tick"] = self._clock
        self.save()
        return data

    def _evict_for(self, incoming_bytes: int) -> list[str]:
        evicted: list[str] = []
        if self.total_bytes() + incoming_bytes <= self.max_bytes:
            return evicted
        candidates = sorted(
            ((k, v) for k, v in self._entries.items() if not v.get("pinned", False)),
            key=lambda kv: (int(kv[1]["last_access_tick"]), kv[0]),
        )
        for key, _meta in candidates:
            if self.total_bytes() + incoming_bytes <= self.max_bytes:
                break
            bp = self._blob_path(key)
            if bp.exists():
                bp.unlink()
            del self._entries[key]
            evicted.append(key)
        if self.total_bytes() + incoming_bytes > self.max_bytes:
            raise RuntimeError("cache disk cap exceeded: remaining entries are pinned")
        return evicted

    def stats(self) -> dict[str, Any]:
        return {
            "entries": len(self._entries),
            "total_bytes": self.total_bytes(),
            "max_bytes": self.max_bytes,
            "bytes_written_total": self._bytes_written_total,
            "daily_tbw_budget_bytes": self.daily_tbw_budget_bytes,
            "idle_residual_bytes": 0,
            "compressed": False,
        }
