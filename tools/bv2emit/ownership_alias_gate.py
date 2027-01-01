#!/usr/bin/env python3
"""BV2-ENT-01 & BV2-ENT-02: Static ownership/region/alias verifier & crypto production gate.

Implements standalone, deterministic, stdlib-only soundness gates motivated by the
`third_party/upstream/blood` audit (`compiler/own/rebind_slot_loan_tests.blood`,
`compiler/own/linear_field_diag_tests.blood`, `compiler/check/for_mut_inline_alias_tests.blood`,
and `pkg/crypto/awslc`).

Controls:
  - BV2-ENT-01: Rejects mutable+shared or mutable+mutable overlapping aliases,
    inline storage-slot rebinds while loaned, use-after-move / double-move on
    owned linear slots, and escaping references across narrower region lifetimes.
  - BV2-ENT-02: Enforces `crypto.awslc` or external TLS termination for
    production/release/enterprise profiles; rejects pure-Blood experimental
    crypto/TLS packages, `verify_tls=false`, and hardcoded key markers.

4-Corner Square Gate: zero external dependencies, deterministic O(N) checks,
bounded input tables (`CWE-400`), `\\Z`-anchored identifiers (`CWE-93`).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")

MAX_SLOTS = 1024
MAX_OPS = 4096
MAX_REGIONS = 64

VALID_STORAGE_MODES = frozenset({"owned", "borrowed", "inline_slot", "heap_lent"})
VALID_LOAN_KINDS = frozenset({"shared", "mut"})
PROD_PROFILES = frozenset({"production", "release", "enterprise"})
DEV_PROFILES = frozenset({"dev", "test", "experiment", "benchmark"})

APPROVED_PROD_CRYPTO_BACKENDS = frozenset(
    {
        "crypto.awslc",
        "pkg/crypto/awslc",
        "external_tls_termination",
        "os_schannel",
        "os_sectransport",
        "external_openssl",
        "external_boringssl",
        "external_rustls_awslc",
    }
)
EXPERIMENTAL_PURE_BLOOD_CRYPTO = frozenset(
    {
        "pure_blood",
        "std.crypto",
        "pkg/crypto/aes_gcm",
        "pkg/crypto/argon2",
        "pkg/crypto/ed25519",
        "pkg/crypto/hmac",
        "pkg/crypto/p256",
        "pkg/crypto/p384",
        "pkg/crypto/pbkdf2",
        "pkg/crypto/rsa",
        "pkg/tls",
        "pkg/tls/pure",
    }
)


def _check_ident(val: Any, label: str) -> str:
    if not isinstance(val, str) or not IDENT_RE.fullmatch(val):
        raise ValueError(f"invalid {label} identifier: {val!r}")
    return val


def _check_int_range(val: Any, label: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
        raise ValueError(f"{label} must be int in {lo}..{hi}, got {val!r}")
    return val


def verify_ownership_and_aliases(ir_doc: Any) -> dict[str, Any]:
    """Verify static ownership, region lifetime, and aliasing invariants on BV2-IR.

    Accepts `bloodv2.ir.v1` or `bloodv2.ir.v2` dictionaries with optional
    per-function `ownership` blocks:
      {
        "regions": [{"name": "fn_root", "depth": 0}, {"name": "inner", "depth": 1}],
        "slots":   [{"name": "buf", "region": "fn_root", "mode": "owned", "copy": false}],
        "ops": [
          {"op": "borrow", "loan": "l1", "slot": "buf", "kind": "shared", "region": "inner"},
          {"op": "borrow", "loan": "l2", "slot": "buf", "kind": "mut", "region": "inner"},
          {"op": "rebind", "slot": "buf"},
          {"op": "move", "slot": "buf"},
          {"op": "use", "slot": "buf"},
          {"op": "end_loan", "loan": "l1"},
          {"op": "store_ref", "loan": "l1", "target_region": "fn_root"},
          {"op": "return_ref", "loan": "l1", "return_region": "fn_root"},
          {"op": "exit_region", "region": "inner"}
        ]
      }

    Returns a structured report `{ok, errors, checked_functions, checked_ops}`.
    Raises `ValueError` on malformed IR structure.
    """
    if not isinstance(ir_doc, dict):
        raise ValueError("IR document must be a JSON object")
    schema = ir_doc.get("schema")
    if schema not in ("bloodv2.ir.v1", "bloodv2.ir.v2"):
        raise ValueError(f"unsupported schema: {schema!r}")
    _check_ident(ir_doc.get("module"), "module")
    funcs = ir_doc.get("functions")
    if not isinstance(funcs, list) or not funcs:
        raise ValueError("functions must be a non-empty list")

    errors: list[dict[str, str]] = []
    checked_ops = 0

    for fn in funcs:
        if not isinstance(fn, dict):
            raise ValueError("each function entry must be an object")
        fname = _check_ident(fn.get("name"), "function")
        own = fn.get("ownership")
        if own is None:
            continue
        if not isinstance(own, dict):
            raise ValueError(f"function {fname!r}: ownership must be an object")

        raw_regions = own.get("regions", [])
        raw_slots = own.get("slots", [])
        raw_ops = own.get("ops", [])
        if not isinstance(raw_regions, list) or len(raw_regions) > MAX_REGIONS:
            raise ValueError(f"regions must be a list of <= {MAX_REGIONS}")
        if not isinstance(raw_slots, list) or len(raw_slots) > MAX_SLOTS:
            raise ValueError(f"slots must be a list of <= {MAX_SLOTS}")
        if not isinstance(raw_ops, list) or len(raw_ops) > MAX_OPS:
            raise ValueError(f"ops must be a list of <= {MAX_OPS}")

        regions: dict[str, int] = {}
        active_regions: set[str] = set()
        for r in raw_regions:
            if not isinstance(r, dict):
                raise ValueError("region entry must be an object")
            rname = _check_ident(r.get("name"), "region")
            if rname in regions:
                raise ValueError(f"duplicate region {rname!r} in {fname!r}")
            depth = _check_int_range(r.get("depth"), "region.depth", 0, 64)
            regions[rname] = depth
            active_regions.add(rname)

        slots: dict[str, dict[str, Any]] = {}
        moved_slots: set[str] = set()
        for s in raw_slots:
            if not isinstance(s, dict):
                raise ValueError("slot entry must be an object")
            sname = _check_ident(s.get("name"), "slot")
            if sname in slots:
                raise ValueError(f"duplicate slot {sname!r} in {fname!r}")
            sreg = _check_ident(s.get("region"), "slot.region")
            if sreg not in regions:
                raise ValueError(f"slot {sname!r} references unknown region {sreg!r}")
            mode = s.get("mode", "owned")
            if mode not in VALID_STORAGE_MODES:
                raise ValueError(f"invalid slot storage mode: {mode!r}")
            is_copy = s.get("copy", False)
            if not isinstance(is_copy, bool):
                raise ValueError(f"slot.copy must be bool for {sname!r}")
            slots[sname] = {"region": sreg, "mode": mode, "copy": is_copy}

        # Active loans: loan_id -> {slot, kind, region}
        loans: dict[str, dict[str, str]] = {}

        def _err(code: str, msg: str, idx: int) -> None:
            errors.append({"function": fname, "op_index": str(idx), "code": code, "message": msg})

        for idx, op_doc in enumerate(raw_ops):
            if not isinstance(op_doc, dict):
                raise ValueError(f"ownership op[{idx}] must be an object")
            checked_ops += 1
            op = op_doc.get("op")
            if op == "borrow":
                lid = _check_ident(op_doc.get("loan"), "loan")
                sname = _check_ident(op_doc.get("slot"), "slot")
                lkind = op_doc.get("kind")
                lreg = _check_ident(op_doc.get("region"), "loan.region")
                if lid in loans:
                    _err("duplicate_loan", f"loan {lid!r} already active", idx)
                    continue
                if sname not in slots:
                    raise ValueError(f"borrow references unknown slot {sname!r}")
                if lreg not in active_regions:
                    _err("dead_region", f"loan {lid!r} targets inactive region {lreg!r}", idx)
                    continue
                if lkind not in VALID_LOAN_KINDS:
                    raise ValueError(f"invalid loan kind: {lkind!r}")
                if sname in moved_slots:
                    _err("borrow_after_move", f"cannot borrow moved slot {sname!r}", idx)
                    continue
                slot_reg = slots[sname]["region"]
                if slot_reg not in active_regions:
                    _err("dangling_slot", f"slot {sname!r} region {slot_reg!r} is no longer active", idx)
                    continue
                # Alias overlap check: mut conflicts with any active loan; shared conflicts with mut.
                for other_id, other in loans.items():
                    if other["slot"] == sname:
                        if lkind == "mut" or other["kind"] == "mut":
                            _err(
                                "alias_overlap",
                                f"loan {lid!r} ({lkind}) overlaps active loan {other_id!r} ({other['kind']}) on slot {sname!r}",
                                idx,
                            )
                            break
                else:
                    loans[lid] = {"slot": sname, "kind": lkind, "region": lreg}
            elif op == "end_loan":
                lid = _check_ident(op_doc.get("loan"), "loan")
                if lid not in loans:
                    _err("unknown_loan", f"cannot end inactive loan {lid!r}", idx)
                else:
                    del loans[lid]
            elif op == "rebind":
                sname = _check_ident(op_doc.get("slot"), "slot")
                if sname not in slots:
                    raise ValueError(f"rebind references unknown slot {sname!r}")
                slot_info = slots[sname]
                active_for_slot = [lid for lid, l in loans.items() if l["slot"] == sname]
                if active_for_slot:
                    _err(
                        "rebind_while_loaned",
                        f"cannot rebind {slot_info['mode']} slot {sname!r} while loaned by {sorted(active_for_slot)}",
                        idx,
                    )
                else:
                    # Rebinding resets moved state for an owned/inline_slot local.
                    moved_slots.discard(sname)
            elif op == "move":
                sname = _check_ident(op_doc.get("slot"), "slot")
                if sname not in slots:
                    raise ValueError(f"move references unknown slot {sname!r}")
                if sname in moved_slots:
                    _err("double_move", f"slot {sname!r} already moved", idx)
                    continue
                active_for_slot = [lid for lid, l in loans.items() if l["slot"] == sname]
                if active_for_slot:
                    _err(
                        "move_while_loaned",
                        f"cannot move slot {sname!r} while loaned by {sorted(active_for_slot)}",
                        idx,
                    )
                    continue
                if not slots[sname]["copy"]:
                    moved_slots.add(sname)
            elif op == "use":
                sname = _check_ident(op_doc.get("slot"), "slot")
                if sname not in slots:
                    raise ValueError(f"use references unknown slot {sname!r}")
                if sname in moved_slots:
                    _err("use_after_move", f"cannot use moved slot {sname!r}", idx)
                elif slots[sname]["region"] not in active_regions:
                    _err("use_after_region_exit", f"slot {sname!r} region exited", idx)
                elif op_doc.get("write") is True:
                    # Mutating a slot directly conflicts with any active shared or mut loan.
                    active_for_slot = [lid for lid, l in loans.items() if l["slot"] == sname]
                    if active_for_slot:
                        _err(
                            "write_while_loaned",
                            f"direct write to slot {sname!r} conflicts with active loans {sorted(active_for_slot)}",
                            idx,
                        )
            elif op in ("store_ref", "return_ref"):
                lid = _check_ident(op_doc.get("loan"), "loan")
                target_key = "target_region" if op == "store_ref" else "return_region"
                treg = _check_ident(op_doc.get(target_key), target_key)
                if lid not in loans:
                    _err("unknown_loan", f"{op} references inactive loan {lid!r}", idx)
                    continue
                if treg not in regions:
                    raise ValueError(f"{op} references unknown region {treg!r}")
                loan = loans[lid]
                slot_depth = regions[slots[loan["slot"]]["region"]]
                target_depth = regions[treg]
                # Larger depth == strictly narrower inner scope; cannot escape to smaller depth.
                if slot_depth > target_depth:
                    _err(
                        "escaping_ref",
                        f"loan {lid!r} of slot {loan['slot']!r} (depth {slot_depth}) escapes into outer region {treg!r} (depth {target_depth})",
                        idx,
                    )
            elif op == "exit_region":
                rname = _check_ident(op_doc.get("region"), "region")
                if rname not in active_regions:
                    _err("double_region_exit", f"region {rname!r} already exited", idx)
                    continue
                active_regions.remove(rname)
                # Drop loans tied to this region and flag any surviving loan referencing a slot in this region.
                for lid in list(loans.keys()):
                    loan = loans[lid]
                    if loan["region"] == rname:
                        del loans[lid]
                    elif slots[loan["slot"]]["region"] == rname:
                        _err(
                            "dangling_loan",
                            f"loan {lid!r} in region {loan['region']!r} outlives slot {loan['slot']!r} in exited region {rname!r}",
                            idx,
                        )
            else:
                raise ValueError(f"unsupported ownership op: {op!r}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "checked_functions": len(funcs),
        "checked_ops": checked_ops,
    }


def check_crypto_production_gate(manifest: Any, *, profile: str) -> dict[str, Any]:
    """BV2-ENT-02: Require `crypto.awslc` or external TLS termination for production.

    Refuses experimental pure-Blood crypto/TLS modules in production/release/enterprise
    profiles unless replaced by `crypto.awslc` or external TLS termination.
    """
    if not isinstance(manifest, dict):
        raise ValueError("crypto manifest must be an object")
    if profile not in PROD_PROFILES and profile not in DEV_PROFILES:
        raise ValueError(f"unknown profile: {profile!r}")

    backend = manifest.get("backend")
    if not isinstance(backend, str) or not backend:
        raise ValueError("crypto manifest requires non-empty 'backend'")

    tls_verify = manifest.get("verify_tls", True)
    if not isinstance(tls_verify, bool):
        raise ValueError("verify_tls must be a boolean")
    if tls_verify is False:
        raise ValueError("BV2-ENT-02: verify_tls=false is forbidden in all profiles")

    if manifest.get("hardcoded_secret_detected") is True:
        raise ValueError("BV2-ENT-02: hardcoded secret marker detected (NTI-154)")

    if manifest.get("default_enabled", False) is True and backend in EXPERIMENTAL_PURE_BLOOD_CRYPTO:
        raise ValueError(f"BV2-ENT-02: experimental crypto backend {backend!r} must keep default_enabled=false")

    is_prod = profile in PROD_PROFILES
    if is_prod:
        if backend in EXPERIMENTAL_PURE_BLOOD_CRYPTO:
            raise ValueError(
                f"BV2-ENT-02: pure-Blood experimental crypto/TLS {backend!r} is rejected for "
                f"profile={profile!r}; use 'crypto.awslc' or 'external_tls_termination'"
            )
        if backend not in APPROVED_PROD_CRYPTO_BACKENDS:
            raise ValueError(
                f"BV2-ENT-02: unapproved crypto backend {backend!r} for profile={profile!r}"
            )
        audit = manifest.get("audit_receipt_sha256")
        if audit is not None and (not isinstance(audit, str) or not HEX64_RE.fullmatch(audit)):
            raise ValueError("audit_receipt_sha256 must be 64 lowercase hex chars when provided")
        return {
            "ok": True,
            "profile": profile,
            "backend": backend,
            "production_eligible": True,
            "warnings": [],
        }

    warnings: list[str] = []
    if backend in EXPERIMENTAL_PURE_BLOOD_CRYPTO:
        warnings.append(f"experimental pure-Blood crypto {backend!r} is dev/test only")
    return {
        "ok": True,
        "profile": profile,
        "backend": backend,
        "production_eligible": backend in APPROVED_PROD_CRYPTO_BACKENDS,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BV2-ENT-01/02 ownership & crypto production gates")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_own = sub.add_parser("verify-ir")
    p_own.add_argument("path", type=Path)
    p_cry = sub.add_parser("check-crypto")
    p_cry.add_argument("path", type=Path)
    p_cry.add_argument("--profile", required=True)
    args = ap.parse_args(argv)
    doc = json.loads(args.path.read_text(encoding="utf-8"))
    if args.cmd == "verify-ir":
        res = verify_ownership_and_aliases(doc)
    else:
        res = check_crypto_production_gate(doc, profile=args.profile)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
