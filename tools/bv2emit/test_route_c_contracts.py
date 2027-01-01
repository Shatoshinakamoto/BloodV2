#!/usr/bin/env python3
"""Unit & negative security tests for Route C Phase 1 contracts."""
from __future__ import annotations

import unittest

from route_c_contracts import (
    check_polycc_backend_slot,
    load_schema_json,
    validate_foreign_surface,
    validate_gui_run_config,
)

FAKE_SHA = "a" * 64


class RouteCContractTests(unittest.TestCase):
    def test_schema_files_load_and_encode_route_c_defaults(self) -> None:
        fs = load_schema_json("foreign-surface-v1.json")
        self.assertFalse(fs["static_allowlist_allowed"])
        self.assertFalse(fs["tier3_probe_default_enabled"])
        self.assertFalse(fs["host_install_scripts_allowed"])
        self.assertFalse(fs["allow_ffi_is_sandbox"])

        gui = load_schema_json("gui-harness-contract-v1.json")
        self.assertTrue(gui["focus_free_required"])
        self.assertFalse(gui["physical_cursor_hijack_allowed"])
        self.assertEqual(gui["defaults"]["idle_residual_mb"], 0)
        self.assertEqual(gui["defaults"]["egress_policy"], "deny")

    def test_foreign_surface_accepts_opaque_unverified_npm_package(self) -> None:
        entry = {
            "schema": "bloodv2.foreign-surface.v1",
            "ecosystem": "npm",
            "package": "@acme/undocumented-chart",
            "version": "2.1.0",
            "integrity_sha256": FAKE_SHA,
            "extraction_tier": 2,
            "trust_tier": "inferred",
            "host_install_scripts_ran": False,
            "needs": ["foreign.unverified", "net.none"],
            "fails": ["runtime.type_mismatch"],
            "symbols": [{"name": "renderChart", "kind": "opaque"}],
        }
        self.assertEqual(validate_foreign_surface(entry)["trust_tier"], "inferred")

    def test_foreign_surface_rejects_unsafe_cases(self) -> None:
        base = {
            "schema": "bloodv2.foreign-surface.v1",
            "ecosystem": "npm",
            "package": "acme-pkg",
            "version": "1.0.0",
            "integrity_sha256": FAKE_SHA,
            "extraction_tier": 3,
            "trust_tier": "runtime_verified",
            "sandboxed": True,
            "opt_in_probe": True,
            "host_install_scripts_ran": False,
            "needs": ["foreign.unverified"],
            "fails": [],
            "symbols": [{"name": "run"}],
        }
        validate_foreign_surface(base)

        for patch in (
            {"host_install_scripts_ran": True},
            {"sandboxed": False},
            {"opt_in_probe": False},
            {"trust_tier": "authoritative"},
            {"claims_sandbox_via_allow_ffi": True},
            {"package": "../evil"},
            {"integrity_sha256": "BAD"},
            {"symbols": [{"name": "ok\nInjected"}]},
        ):
            bad = dict(base, **patch)
            with self.assertRaises(ValueError, msg=f"expected failure for {patch}"):
                validate_foreign_surface(bad)

    def test_gui_harness_enforces_ccr1_ccr5_ccr6(self) -> None:
        good = {
            "schema": "bloodv2.gui-harness-contract.v1",
            "backend": "cdp_headless",
            "focus_free": True,
            "hijack_physical_cursor": False,
            "egress_policy": "deny",
            "max_steps": 50,
            "timeout_seconds": 30,
            "max_frames": 100,
            "max_frame_bytes": 26_214_400,
            "idle_residual_mb": 0,
        }
        self.assertEqual(validate_gui_run_config(good)["backend"], "cdp_headless")
        for patch in (
            {"focus_free": False},
            {"hijack_physical_cursor": True},
            {"egress_policy": "allow"},
            {"max_steps": 9999},
            {"idle_residual_mb": 5},
            {"backend": "real_mouse_hijack"},
        ):
            with self.assertRaises(ValueError, msg=f"expected failure for {patch}"):
                validate_gui_run_config(dict(good, **patch))

    def test_polycc_exp_opt_in_and_release_block(self) -> None:
        with self.assertRaises(ValueError):
            check_polycc_backend_slot("polycc-exp", "dev_check", opt_in=False)
        res = check_polycc_backend_slot("polycc-exp", "dev_check", opt_in=True)
        self.assertTrue(res["dev_check_only"])
        for blocked in ("polycc-exp", "ftlc", "ftlc-dev-check", "ftl-ts-beta"):
            with self.assertRaises(ValueError):
                check_polycc_backend_slot(blocked, "release", opt_in=True)
        ok = check_polycc_backend_slot("clang", "release", opt_in=False)
        self.assertFalse(ok["dev_check_only"])


if __name__ == "__main__":
    unittest.main()
