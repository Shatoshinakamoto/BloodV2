#!/usr/bin/env python3
"""Unit tests for BV2-ENT-17 kernel boot harness spec (`kernel_boot_spec.py`)."""
from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from kernel_boot_spec import (
    DEFAULT_ENABLED,
    MAX_MEMORY_MIB,
    MAX_TIMEOUT_S,
    MULTIBOOT2_ARCH_I386,
    MULTIBOOT2_HEADER_LENGTH,
    MULTIBOOT2_MAGIC,
    SERIAL_MARKER,
    build_kernel_harness_bundle,
    build_multiboot2_header_spec,
    build_qemu_boot_spec,
    probe_qemu_host,
)


def _sample_doc() -> dict:
    return {
        "schema": "bloodv2.ir.v1",
        "module": "early_guard",
        "functions": [
            {
                "name": "check_addr",
                "needs": [],
                "fails": [],
                "params": [{"name": "addr", "type": "i64"}],
                "return_type": "i64",
                "requires": [],
                "body": {"kind": "var", "name": "addr"},
            }
        ],
        "entry": {"function": "check_addr", "args": [4096]},
    }


class KernelBootSpecTests(unittest.TestCase):
    def test_default_off_and_ccr6_enforcement(self) -> None:
        self.assertFalse(DEFAULT_ENABLED)
        with self.assertRaisesRegex(ValueError, "default_enabled=False"):
            build_qemu_boot_spec("c_freestanding", "multiboot2", "build/k.elf")

        mb_c = build_qemu_boot_spec(
            "c_freestanding",
            "multiboot2",
            "build/early_guard_c.elf",
            memory_mib=MAX_MEMORY_MIB,
            timeout_s=MAX_TIMEOUT_S,
            opt_in=True,
        )
        self.assertEqual(mb_c["network"], "net.none")
        self.assertFalse(mb_c["shell"])
        self.assertFalse(mb_c["live_boot_verified"])
        self.assertEqual(mb_c["expected_serial_marker"], SERIAL_MARKER)
        self.assertIn("-net", mb_c["argv"])
        net_idx = mb_c["argv"].index("-net")
        self.assertEqual(mb_c["argv"][net_idx + 1], "none")
        self.assertIn("-display", mb_c["argv"])
        self.assertIn("-no-reboot", mb_c["argv"])
        self.assertIn("-kernel", mb_c["argv"])

        ovmf_rs = build_qemu_boot_spec(
            "rust_nostd",
            "ovmf_uefi",
            "build/esp.img",
            ovmf_code_path="fw/OVMF_CODE.fd",
            ovmf_vars_path="fw/OVMF_VARS.fd",
            memory_mib=256,
            timeout_s=10.0,
            opt_in=True,
        )
        self.assertEqual(ovmf_rs["boot_mode"], "ovmf_uefi")
        self.assertTrue(ovmf_rs["ovmf_firmware"]["readonly"])
        self.assertIn("if=pflash,format=raw,readonly=on,file=fw/OVMF_CODE.fd", ovmf_rs["argv"])

    def test_multiboot2_header_checksum_invariant(self) -> None:
        hdr = build_multiboot2_header_spec("early_guard", "rust_nostd")
        self.assertEqual(hdr["magic_hex"], f"0x{MULTIBOOT2_MAGIC:08X}")
        checksum = int(hdr["checksum_hex"], 16)
        total = (MULTIBOOT2_MAGIC + MULTIBOOT2_ARCH_I386 + MULTIBOOT2_HEADER_LENGTH + checksum) & 0xFFFFFFFF
        self.assertEqual(total, 0)
        self.assertIn("ENTRY(_start)", hdr["linker_script"])
        self.assertIn("KEEP(*(.multiboot2))", hdr["linker_script"])
        self.assertEqual(len(hdr["linker_script_sha256"]), 64)

    def test_caps_and_injection_guards(self) -> None:
        # Memory cap > 512 MiB rejected.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("c_freestanding", "multiboot2", "build/k.elf", memory_mib=513, opt_in=True)
        # Timeout cap > 15 s rejected.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("c_freestanding", "multiboot2", "build/k.elf", timeout_s=15.1, opt_in=True)
        # Bool rejected for numeric caps.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("c_freestanding", "multiboot2", "build/k.elf", memory_mib=True, opt_in=True)
        # Shell metacharacter & QEMU comma option injection rejected.
        for bad_path in ("build/k;rm.elf", "build/k,snapshot=off.elf", "../escape.elf"):
            with self.assertRaises(ValueError):
                build_qemu_boot_spec("c_freestanding", "multiboot2", bad_path, opt_in=True)
        # Missing OVMF firmware args rejected.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("rust_nostd", "ovmf_uefi", "build/esp.img", opt_in=True)
        # Wrong extension rejected.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("rust_nostd", "multiboot2", "build/esp.iso", opt_in=True)
        # Unsupported target rejected.
        with self.assertRaises(ValueError):
            build_qemu_boot_spec("python", "multiboot2", "build/k.elf", opt_in=True)

    def test_probe_qemu_graceful_missing_and_found(self) -> None:
        real_probe = probe_qemu_host()
        self.assertFalse(real_probe["live_boot_verified"])
        if shutil.which("qemu-system-x86_64"):
            self.assertEqual(real_probe["status"], "qemu_found")
        else:
            self.assertEqual(real_probe["status"], "qemu_missing")

        with mock.patch("kernel_boot_spec.shutil.which", return_value=None):
            p_miss = probe_qemu_host()
            self.assertEqual(p_miss["status"], "qemu_missing")
            spec_miss = build_qemu_boot_spec("c_freestanding", "multiboot2", "build/k.elf", opt_in=True)
            self.assertEqual(spec_miss["verification_state"], "spec_only_qemu_missing")

        with mock.patch("kernel_boot_spec.shutil.which", return_value="/usr/bin/qemu-system-x86_64"):
            p_found = probe_qemu_host()
            self.assertEqual(p_found["status"], "qemu_found")
            spec_found = build_qemu_boot_spec("rust_nostd", "multiboot2", "build/k.elf", opt_in=True)
            self.assertEqual(spec_found["verification_state"], "spec_only_not_executed")
            self.assertEqual(spec_found["argv"][0], "/usr/bin/qemu-system-x86_64")

    def test_bundle_for_both_targets_and_needs_fail_closed(self) -> None:
        bundle = build_kernel_harness_bundle(_sample_doc(), opt_in=True)
        self.assertEqual(set(bundle["targets"].keys()), {"c_freestanding", "rust_nostd"})
        self.assertFalse(bundle["default_enabled"])
        bad_doc = _sample_doc()
        bad_doc["functions"][0]["needs"] = ["net.http"]
        with self.assertRaises(ValueError):
            build_kernel_harness_bundle(bad_doc, opt_in=True)


if __name__ == "__main__":
    unittest.main()
