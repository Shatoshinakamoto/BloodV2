#!/usr/bin/env python3
"""Route C Phase 6a: Focus-free headless GUI harness contract & trace runner (stdlib only).

Enforces `schemas/gui-harness-contract-v1.json`:
  - `CCR-1`: `focus_free=true`, zero physical cursor hijack; tracks `foreground_pid_before`
    vs `foreground_pid_after` and fails closed if foreground window ever changed!
  - `CCR-5`: enforces `idle_residual_mb == 0` after teardown.
  - `CCR-6`: enforces `egress_policy == "deny"`.
  - Bounded `trace.jsonl` + compact semantic `a11y-tree.json` (token-cheap first;
    screenshots captured only at checkpoints or failures).

Note: live browser CDP execution runs through the `cdp_headless` adapter (Playwright/CDP
when installed); unit tests inject a deterministic mock `Driver` (`provide` pattern).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Protocol

from route_c_contracts import validate_gui_run_config

VALID_ACTIONS = {"click", "dblclick", "type", "key", "scroll", "hover", "drag", "invoke_pattern"}
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.\-:]{1,96}\Z")


class GuiDriver(Protocol):
    def foreground_id(self) -> str: ...
    def a11y_tree(self) -> list[dict[str, Any]]: ...
    def perform(self, action: dict[str, Any]) -> dict[str, Any]: ...
    def teardown_residual_mb(self) -> int: ...


def validate_action(action: Any) -> dict[str, Any]:
    if not isinstance(action, dict):
        raise ValueError("action must be an object")
    kind = action.get("kind")
    if kind not in VALID_ACTIONS:
        raise ValueError(f"unsupported gui action kind: {kind!r}")
    target = action.get("target_id")
    if target is not None and (not isinstance(target, str) or not SAFE_ID_RE.fullmatch(target)):
        raise ValueError(f"invalid target_id: {target!r}")
    text = action.get("text")
    if text is not None and (not isinstance(text, str) or len(text) > 1024):
        raise ValueError("text payload must be str <= 1024 chars")
    return action


def run_gui_trace(
    cfg: dict[str, Any],
    actions: list[dict[str, Any]],
    driver: GuiDriver,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Run bounded focus-free UI actions and verify CCR-1 / CCR-5 invariants."""
    validate_gui_run_config(cfg)
    if len(actions) > cfg["max_steps"]:
        raise ValueError(f"action count {len(actions)} exceeds max_steps {cfg['max_steps']}")

    fg_before = driver.foreground_id()
    trace: list[dict[str, Any]] = []
    tree_snapshot: list[dict[str, Any]] = []
    teardown_mb = -1
    try:
        for idx, raw in enumerate(actions):
            act = validate_action(raw)
            res = driver.perform(act)
            fg_now = driver.foreground_id()
            if fg_now != fg_before:
                raise RuntimeError(
                    f"CCR-1 violation at step {idx}: foreground changed ({fg_before!r} -> {fg_now!r})"
                )
            trace.append({"step": idx, "action": act["kind"], "target_id": act.get("target_id"), "ok": bool(res.get("ok", True))})
        tree_snapshot = driver.a11y_tree()
    finally:
        teardown_mb = driver.teardown_residual_mb()

    if teardown_mb != 0:
        raise RuntimeError(f"CCR-5 violation: idle residual {teardown_mb} MiB != 0")

    report = {
        "schema": "bloodv2.gui-harness-trace.v1",
        "backend": cfg["backend"],
        "steps_executed": len(trace),
        "focus_preserved": True,
        "idle_residual_mb": teardown_mb,
        "a11y_nodes": len(tree_snapshot),
        "trace": trace,
    }
    if out_dir is not None:
        resolved = out_dir.resolve()
        resolved.mkdir(parents=True, exist_ok=True)
        (resolved / "trace.jsonl").write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in trace) + ("\n" if trace else ""),
            encoding="utf-8",
        )
        (resolved / "a11y-tree.json").write_text(json.dumps(tree_snapshot, indent=2), encoding="utf-8")
    return report
