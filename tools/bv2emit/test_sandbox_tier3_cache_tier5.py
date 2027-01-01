#!/usr/bin/env python3
"""Unit tests for BV2-ENT-07 & BV2-ENT-08 (`sandbox_tier3_cache_tier5.py`)."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from sandbox_tier3_cache_tier5 import (
    DEFAULT_ENABLED,
    MIN_FREE_OS_RAM_BYTES,
    Tier5CasIndex,
    build_tier3_probe_spec,
)


class SandboxTier3CacheTier5Tests(unittest.TestCase):
    def test_tier3_default_off_and_ccr6_enforcement(self) -> None:
        self.assertFalse(DEFAULT_ENABLED)
        with self.assertRaisesRegex(ValueError, "default_enabled=False"):
            build_tier3_probe_spec("bubblewrap", ["node", "--version"])

        bwrap = build_tier3_probe_spec(
            "bubblewrap",
            ["python3", "-I", "/mnt/ro0/probe.py"],
            ro_mounts=["/opt/pkg"],
            timeout_s=1.5,
            memory_mib=128,
            opt_in=True,
        )
        self.assertEqual(bwrap["network"], "net.none")
        self.assertFalse(bwrap["shell"])
        self.assertIn("--unshare-net", bwrap["argv"])
        self.assertIn("--clearenv", bwrap["argv"])

        podman = build_tier3_probe_spec(
            "podman",
            ["node", "-v"],
            oci_image="docker.io/library/node@sha256:" + "a" * 64,
            opt_in=True,
        )
        self.assertIn("--network=none", podman["argv"])
        self.assertIn("--cap-drop=ALL", podman["argv"])
        self.assertIn("--read-only", podman["argv"])

        with self.assertRaises(ValueError):
            build_tier3_probe_spec("podman", ["node", "-v"], oci_image="node:latest", opt_in=True)

        appc = build_tier3_probe_spec("appcontainer", ["probe.exe"], opt_in=True)
        self.assertEqual(appc["appcontainer_capabilities"], [])
        self.assertTrue(appc["job_object"]["kill_on_job_close"])

        # Hard resource caps & injection guards.
        with self.assertRaises(ValueError):
            build_tier3_probe_spec("bubblewrap", ["node"], timeout_s=3.0, opt_in=True)
        with self.assertRaises(ValueError):
            build_tier3_probe_spec("bubblewrap", ["node"], memory_mib=512, opt_in=True)
        with self.assertRaises(ValueError):
            build_tier3_probe_spec("bubblewrap", ["node;rm"], opt_in=True)
        with self.assertRaises(ValueError):
            build_tier3_probe_spec("bubblewrap", ["node"], ro_mounts=["../secret"], opt_in=True)

    def test_tier5_cas_lru_pin_ram_floor_and_tbw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cas"
            free_ram = [MIN_FREE_OS_RAM_BYTES + 1024]
            cas = Tier5CasIndex(
                root,
                max_bytes=20,
                daily_tbw_budget_bytes=40,
                free_ram_fn=lambda: free_ram[0],
            )
            r1 = cas.put_bytes("uv", b"12345678", pinned=True, label="pinned-rt")
            r2 = cas.put_bytes("pnpm", b"abcdefgh", label="lru-victim")
            # Hit r1, then insert 10 bytes -> must evict r2 (not pinned r1).
            self.assertEqual(cas.get_bytes(r1["sha256"]), b"12345678")
            r3 = cas.put_bytes("wasi", b"0123456789", label="new-blob")
            self.assertEqual(r3["evicted"], [r2["sha256"]])
            self.assertIsNone(cas.get_bytes(r2["sha256"]))
            self.assertEqual(cas.get_bytes(r3["sha256"]), b"0123456789")
            self.assertEqual(cas.stats()["idle_residual_bytes"], 0)
            self.assertFalse(cas.stats()["compressed"])

            # Cache hit preserves content without charging TBW write budget.
            hit = cas.put_bytes("wasi", b"0123456789")
            self.assertTrue(hit["cache_hit"])

            # FLM-05: refuse staging when free OS RAM < 1 GiB.
            free_ram[0] = MIN_FREE_OS_RAM_BYTES - 1
            with self.assertRaises(MemoryError):
                cas.put_bytes("oci", b"xyz")
            free_ram[0] = MIN_FREE_OS_RAM_BYTES

            # DRV-13: refuse write beyond daily TBW budget (26 bytes already written, cap 40).
            with self.assertRaisesRegex(RuntimeError, "DRV-13"):
                cas.put_bytes("oci", b"123456789012345")

            # Disk cap error when pinned entries block eviction (need 16 bytes, pinned=8, max=20).
            cas2 = Tier5CasIndex(
                Path(tmp) / "cas2",
                max_bytes=20,
                free_ram_fn=lambda: MIN_FREE_OS_RAM_BYTES,
            )
            cas2.put_bytes("mise", b"12345678", pinned=True)
            with self.assertRaisesRegex(RuntimeError, "pinned"):
                cas2.put_bytes("mise", b"ABCDEFGHIJKLMN")

            # Reject bad SHA-256 key and detect tampered blob on read.
            with self.assertRaises(ValueError):
                cas.get_bytes("../escape")
            tamper_key = hashlib.sha256(b"12345678").hexdigest()
            blob_file = root / "blobs" / tamper_key[:2] / tamper_key
            blob_file.write_bytes(b"corrupt!")
            with self.assertRaisesRegex(ValueError, "integrity mismatch"):
                cas.get_bytes(tamper_key)


if __name__ == "__main__":
    unittest.main()
