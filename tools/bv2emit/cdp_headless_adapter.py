#!/usr/bin/env python3
"""BV2-ENT-05: CCR-1 focus-free headless CDP adapter spec & layout diff scorer (stdlib only).

Implements the standalone `cdp_headless` Wave 6a adapter companion to `gui_harness.py`:
  - Strict loopback-only URL guard (`http`/`https` on `127.0.0.1`, `localhost`, or `[::1]`;
    rejects remote hosts, userinfo, non-HTTP schemes, control chars, and IP-encoding bypasses).
  - Zero external fetches (`CCR-6` / `egress_policy == "deny"`): Chromium launch spec uses
    argv-only flags (`shell=False`), `--headless=new`, `--host-resolver-rules`, and request
    abort policy for any non-loopback origin.
  - `CCR-1` focus-free enforcement: zero physical cursor hijack, zero foreground activation,
    `verify_hwnd_unchanged` check, and optional delegation to `gui_harness.run_gui_trace`.
  - Deterministic perceptual hash (8x8 dHash, pure stdlib with optional PNG/PPM/raw-grid
    decoding) + Hamming distance scorer.
  - Deterministic structural accessibility/DOM tree diff scorer (`added`, `removed`,
    `changed`, `exact_match`, `layout_shift_only`, `similarity`).
  - Graceful skip reporting when Playwright or Chromium is absent on the host. Never
    fabricates live CDP verification results (`live_cdp_verified: False` unless a real
    verified run actually completes).
"""
from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import re
import shutil
import struct
import sys
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from gui_harness import GuiDriver, run_gui_trace
from route_c_contracts import validate_gui_run_config

DEFAULT_ENABLED = False
ADAPTER_SCHEMA = "bloodv2.cdp-headless-adapter.v1"
DIFF_SCHEMA = "bloodv2.cdp-layout-diff.v1"
PROBE_SCHEMA = "bloodv2.cdp-host-probe.v1"

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_URL_LENGTH = 2048
MAX_IMAGE_BYTES = 52_428_800
MAX_IMAGE_DIM = 8192
MAX_TREE_NODES = 10_000

CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\x00]")
HEX16_RE = re.compile(r"^[0-9a-f]{16}\Z")
HWND_RE = re.compile(r"^[A-Za-z0-9_.\-:]{1,128}\Z")

_STANDARD_WINDOWS_BROWSERS: tuple[tuple[str, str], ...] = (
    ("chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    ("chrome", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ("msedge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ("msedge", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _check_safe_dir_path(path_str: Any, label: str) -> str:
    if not isinstance(path_str, str) or not path_str or len(path_str) > 512:
        raise ValueError(f"invalid {label}: {path_str!r}")
    if SHELL_META_RE.search(path_str):
        raise ValueError(f"CCR-6: unsafe character rejected in {label}: {path_str!r}")
    p = Path(path_str)
    if ".." in p.parts:
        raise ValueError(f"CWE-22: parent traversal rejected in {label}: {path_str!r}")
    return path_str


def validate_loopback_url(url: Any) -> dict[str, Any]:
    """Strictly validate that `url` targets an HTTP/HTTPS loopback origin only.

    Blocks external hosts, DNS-rebinding suffixes (`localhost.evil.com`), decimal/hex/octal
    IP literals, `0.0.0.0`, `127.0.0.2`, embedded userinfo, non-HTTP schemes, and control chars.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(f"CCR-6: invalid URL length/type: {url!r}")
    if CTRL_OR_WS_RE.search(url):
        raise ValueError("CCR-6: whitespace or control character rejected in URL")
    if "\\" in url:
        raise ValueError("CCR-6: backslash rejected in URL")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"CCR-6: disallowed URL scheme {scheme!r}; only http/https allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("CCR-6: embedded URL userinfo is forbidden")

    raw_host = parts.hostname
    if not raw_host:
        raise ValueError("CCR-6: URL missing hostname")
    host = raw_host.lower()

    # Reject raw alternate netloc forms such as trailing dot, zone IDs, or non-canonical IPv4/6.
    if "%" in raw_host or host.endswith("."):
        raise ValueError(f"CCR-6: non-canonical loopback host rejected: {raw_host!r}")
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"CCR-6: non-loopback host rejected: {raw_host!r}")
    if host != "localhost":
        addr = ipaddress.ip_address(host)
        if not addr.is_loopback or str(addr) != host:
            raise ValueError(f"CCR-6: non-canonical loopback IP rejected: {raw_host!r}")
        # Verify netloc authority prefix matches literal host without alternate encoding.
        authority_host = parts.netloc.rsplit(":", 1)[0] if not parts.netloc.startswith("[") else parts.netloc.split("]", 1)[0] + "]"
        expected_authority_host = f"[{host}]" if ":" in host else host
        if authority_host != expected_authority_host:
            raise ValueError(f"CCR-6: alternate loopback encoding rejected: {parts.netloc!r}")

    port = parts.port  # raises ValueError on invalid or out-of-range port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"CCR-6: invalid port: {port!r}")

    canonical_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    origin = f"{scheme}://{canonical_host}:{port if port is not None else default_port}"
    return {
        "url": url,
        "scheme": scheme,
        "host": host,
        "port": port if port is not None else default_port,
        "origin": origin,
    }


def is_request_allowed(url: Any) -> bool:
    """Return True iff a subresource fetch URL stays strictly on loopback (or `about:blank`)."""
    if url == "about:blank":
        return True
    try:
        validate_loopback_url(url)
    except ValueError:
        return False
    return True


def verify_hwnd_unchanged(before_id: Any, after_id: Any) -> dict[str, Any]:
    """Verify CCR-1 invariant that the OS foreground window identifier never changed."""
    if not isinstance(before_id, str) or not HWND_RE.fullmatch(before_id):
        raise ValueError(f"invalid foreground before_id: {before_id!r}")
    if not isinstance(after_id, str) or not HWND_RE.fullmatch(after_id):
        raise ValueError(f"invalid foreground after_id: {after_id!r}")
    preserved = before_id == after_id
    return {
        "focus_preserved": preserved,
        "before_id": before_id,
        "after_id": after_id,
    }


def probe_cdp_host(*, include_standard_paths: bool = True) -> dict[str, Any]:
    """Gracefully probe Playwright + Chromium/Chrome/Edge availability without launching anything."""
    playwright_installed = importlib.util.find_spec("playwright") is not None
    browser_kind: str | None = None
    browser_path: str | None = None
    path_source: str | None = None

    for name in ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge"):
        hit = shutil.which(name)
        if hit:
            browser_kind = name
            browser_path = hit
            path_source = "PATH"
            break

    if browser_path is None and include_standard_paths:
        for name, candidate in _STANDARD_WINDOWS_BROWSERS:
            if Path(candidate).is_file():
                browser_kind = name
                browser_path = candidate
                path_source = "standard_install_path"
                break

    if not playwright_installed and browser_path is None:
        status = "playwright_and_browser_missing"
    elif not playwright_installed:
        status = "playwright_missing"
    elif browser_path is None:
        status = "browser_missing"
    else:
        status = "ready_for_opt_in_run"

    return {
        "schema": PROBE_SCHEMA,
        "playwright_installed": playwright_installed,
        "browser_kind": browser_kind,
        "browser_path": browser_path,
        "browser_source": path_source,
        "live_cdp_ready": playwright_installed and browser_path is not None,
        "live_cdp_verified": False,
        "status": status,
    }


def build_cdp_launch_spec(
    target_url: str,
    cfg: dict[str, Any],
    *,
    browser_path: str = "chromium",
    user_data_dir: str | None = None,
    viewport_width: int = 1280,
    viewport_height: int = 720,
    opt_in: bool = False,
) -> dict[str, Any]:
    """Build a CCR-1 / CCR-6 argv-only headless Chromium CDP launch specification.

    Does not spawn a process or touch the foreground window.
    """
    if cfg.get("backend") != "cdp_headless":
        raise ValueError(f"cdp_headless_adapter requires backend='cdp_headless', got {cfg.get('backend')!r}")
    validate_gui_run_config(cfg)
    parsed = validate_loopback_url(target_url)

    safe_browser = _check_safe_dir_path(browser_path, "browser_path")
    if (
        isinstance(viewport_width, bool)
        or isinstance(viewport_height, bool)
        or not isinstance(viewport_width, int)
        or not isinstance(viewport_height, int)
        or not (64 <= viewport_width <= 3840)
        or not (64 <= viewport_height <= 2160)
    ):
        raise ValueError(f"invalid viewport dimensions: {viewport_width!r}x{viewport_height!r}")

    argv: list[str] = [
        safe_browser,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-sync",
        "--disable-translate",
        "--metrics-recording-only",
        "--mute-audio",
        "--disable-features=MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        f"--window-size={viewport_width},{viewport_height}",
    ]
    if user_data_dir is not None:
        safe_dir = _check_safe_dir_path(user_data_dir, "user_data_dir")
        argv.append(f"--user-data-dir={safe_dir}")
    argv.append(parsed["url"])

    return {
        "schema": ADAPTER_SCHEMA,
        "backend": "cdp_headless",
        "default_enabled": DEFAULT_ENABLED,
        "opt_in": bool(opt_in),
        "shell": False,
        "argv": argv,
        "target_origin": parsed["origin"],
        "focus_free": True,
        "hijack_physical_cursor": False,
        "hwnd_policy": "no_foreground_activation",
        "egress_policy": "deny",
        "external_fetches_allowed": False,
        "route_abort_rule": "abort_non_loopback",
        "idle_residual_mb_target": 0,
        "timeout_seconds": cfg["timeout_seconds"],
        "max_steps": cfg["max_steps"],
    }


def _rgb_to_luma(r: int, g: int, b: int) -> int:
    return (299 * r + 587 * g + 114 * b) // 1000


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_to_gray_grid(data: bytes) -> list[list[int]]:
    """Minimal pure-stdlib PNG decoder for 8-bit non-interlaced grayscale/RGB/RGBA PNGs."""
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError(f"PNG exceeds max allowed bytes ({MAX_IMAGE_BYTES})")
    if not data.startswith(_PNG_SIGNATURE):
        raise ValueError("invalid PNG signature")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    ihdr_seen = False
    idat_parts: list[bytes] = []

    while pos < len(data):
        if pos + 8 > len(data):
            raise ValueError("truncated PNG chunk header")
        length, ctype = struct.unpack(">I4s", data[pos : pos + 8])
        pos += 8
        if pos + length + 4 > len(data):
            raise ValueError("truncated PNG chunk payload")
        payload = data[pos : pos + length]
        pos += length + 4  # skip CRC
        if ctype == b"IHDR":
            if length != 13:
                raise ValueError("invalid IHDR length")
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", payload)
            if comp != 0 or flt != 0 or interlace != 0:
                raise ValueError("unsupported PNG compression/filter/interlace mode")
            if bit_depth != 8:
                raise ValueError(f"unsupported PNG bit_depth={bit_depth}; expected 8")
            if width < 1 or height < 1 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
                raise ValueError(f"PNG dimensions out of range: {width}x{height}")
            ihdr_seen = True
        elif ctype == b"IDAT":
            idat_parts.append(payload)
        elif ctype == b"IEND":
            break

    if not ihdr_seen or not idat_parts:
        raise ValueError("PNG missing IHDR or IDAT chunk")

    channels_map = {0: 1, 2: 3, 4: 2, 6: 4}
    if color_type not in channels_map:
        raise ValueError(f"unsupported PNG color_type={color_type}")
    bpp = channels_map[color_type]
    stride = width * bpp
    expected_raw = height * (1 + stride)
    if expected_raw > MAX_IMAGE_BYTES:
        raise ValueError("decompressed PNG exceeds max allowed size")

    decomp = zlib.decompressobj()
    raw = decomp.decompress(b"".join(idat_parts), expected_raw + 1)
    if len(raw) != expected_raw:
        raise ValueError("PNG decompressed byte length mismatch")

    prev = bytearray(stride)
    grid: list[list[int]] = []
    offset = 0
    for _ in range(height):
        ftype = raw[offset]
        offset += 1
        row = bytearray(raw[offset : offset + stride])
        offset += stride
        if ftype == 1:  # Sub
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        elif ftype != 0:
            raise ValueError(f"invalid PNG filter type: {ftype}")
        prev = row

        gray_row: list[int] = []
        if bpp in (1, 2):
            for x in range(width):
                gray_row.append(row[x * bpp])
        else:
            for x in range(width):
                base = x * bpp
                gray_row.append(_rgb_to_luma(row[base], row[base + 1], row[base + 2]))
        grid.append(gray_row)
    return grid


def _normalize_to_gray_grid(
    image: Any,
    *,
    width: int | None = None,
    height: int | None = None,
    channels: int = 1,
) -> list[list[int]]:
    if isinstance(image, Path):
        data = image.read_bytes()
        return _decode_png_to_gray_grid(data)
    if isinstance(image, (bytes, bytearray)):
        if width is None and height is None and bytes(image).startswith(_PNG_SIGNATURE):
            return _decode_png_to_gray_grid(bytes(image))
        if width is None or height is None:
            raise ValueError("raw byte buffer requires explicit width and height")
        if channels not in (1, 3, 4):
            raise ValueError(f"unsupported channels={channels}; expected 1, 3, or 4")
        if width < 1 or height < 1 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
            raise ValueError(f"invalid image dimensions: {width}x{height}")
        expected = width * height * channels
        if len(image) != expected:
            raise ValueError(f"raw buffer size {len(image)} != expected {expected}")
        grid: list[list[int]] = []
        for y in range(height):
            row_out: list[int] = []
            row_start = y * width * channels
            for x in range(width):
                idx = row_start + x * channels
                if channels == 1:
                    row_out.append(int(image[idx]))
                else:
                    row_out.append(_rgb_to_luma(int(image[idx]), int(image[idx + 1]), int(image[idx + 2])))
            grid.append(row_out)
        return grid

    if not isinstance(image, list) or not image:
        raise ValueError("image must be a non-empty 2D list, PNG bytes, raw bytes, or Path")
    h = len(image)
    if h > MAX_IMAGE_DIM or not isinstance(image[0], list) or not image[0]:
        raise ValueError("image rows must be non-empty lists within dimension bounds")
    w = len(image[0])
    if w > MAX_IMAGE_DIM:
        raise ValueError("image width exceeds max dimension")
    out: list[list[int]] = []
    for row in image:
        if not isinstance(row, list) or len(row) != w:
            raise ValueError("image rows must have uniform width")
        out_row: list[int] = []
        for px in row:
            if isinstance(px, (tuple, list)) and len(px) in (3, 4):
                vals = [int(c) for c in px[:3]]
                if any(v < 0 or v > 255 for v in vals):
                    raise ValueError(f"pixel channel out of 0..255 range: {px!r}")
                out_row.append(_rgb_to_luma(vals[0], vals[1], vals[2]))
            elif not isinstance(px, bool) and isinstance(px, int) and 0 <= px <= 255:
                out_row.append(px)
            else:
                raise ValueError(f"invalid pixel value: {px!r}")
        out.append(out_row)
    return out


def _resample_9x8(grid: list[list[int]]) -> list[list[int]]:
    src_h = len(grid)
    src_w = len(grid[0])
    dst_w, dst_h = 9, 8
    out: list[list[int]] = []
    for dy in range(dst_h):
        y0 = dy * src_h / dst_h
        y1 = (dy + 1) * src_h / dst_h
        iy0 = int(y0)
        iy1 = min(src_h - 1, int(y1 - 1e-12)) if y1 > y0 else iy0
        row_out: list[int] = []
        for dx in range(dst_w):
            x0 = dx * src_w / dst_w
            x1 = (dx + 1) * src_w / dst_w
            ix0 = int(x0)
            ix1 = min(src_w - 1, int(x1 - 1e-12)) if x1 > x0 else ix0
            total = 0.0
            weight = 0.0
            for sy in range(iy0, iy1 + 1):
                wy = min(y1, sy + 1.0) - max(y0, float(sy))
                if wy <= 0.0:
                    continue
                for sx in range(ix0, ix1 + 1):
                    wx = min(x1, sx + 1.0) - max(x0, float(sx))
                    if wx <= 0.0:
                        continue
                    cell_w = wx * wy
                    total += grid[sy][sx] * cell_w
                    weight += cell_w
            val = int(round(total / weight)) if weight > 0.0 else grid[min(iy0, src_h - 1)][min(ix0, src_w - 1)]
            row_out.append(max(0, min(255, val)))
        out.append(row_out)
    return out


def compute_dhash_8x8(
    image: Any,
    *,
    width: int | None = None,
    height: int | None = None,
    channels: int = 1,
) -> str:
    """Compute a deterministic 64-bit horizontal difference hash (8x8 dHash, 16 hex chars).

    Resamples input to 9x8 BT.601 luminance via deterministic area averaging, then sets
    bit `(y * 8 + x)` when `left_px > right_px`.
    """
    gray = _normalize_to_gray_grid(image, width=width, height=height, channels=channels)
    small = _resample_9x8(gray)
    bits = 0
    for y in range(8):
        for x in range(8):
            bits = (bits << 1) | (1 if small[y][x] > small[y][x + 1] else 0)
    return f"{bits:016x}"


def dhash_hamming_distance(hash_a: str, hash_b: str) -> int:
    if not isinstance(hash_a, str) or not HEX16_RE.fullmatch(hash_a):
        raise ValueError(f"invalid dHash hex string: {hash_a!r}")
    if not isinstance(hash_b, str) or not HEX16_RE.fullmatch(hash_b):
        raise ValueError(f"invalid dHash hex string: {hash_b!r}")
    return (int(hash_a, 16) ^ int(hash_b, 16)).bit_count()


def dhash_similarity(hash_a: str, hash_b: str) -> float:
    return round(1.0 - (dhash_hamming_distance(hash_a, hash_b) / 64.0), 6)


def _normalize_tree_map(tree: Any, label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(tree, list) or len(tree) > MAX_TREE_NODES:
        raise ValueError(f"{label} must be a list of <= {MAX_TREE_NODES} nodes")
    mapping: dict[str, dict[str, Any]] = {}
    for idx, node in enumerate(tree):
        if not isinstance(node, dict):
            raise ValueError(f"{label}[{idx}] must be an object")
        raw_id = node.get("id")
        role = node.get("role", "")
        if isinstance(raw_id, str) and raw_id:
            key = f"id:{raw_id}"
            if key in mapping:
                # Disambiguate duplicate IDs deterministically instead of dropping nodes.
                key = f"id:{raw_id}#{idx}"
        else:
            key = f"pos:{idx}:{role}"
        normalized: dict[str, Any] = {
            "id": raw_id,
            "role": role,
            "label": node.get("label", node.get("name", "")),
            "bounds": list(node["bounds"]) if isinstance(node.get("bounds"), (list, tuple)) else node.get("bounds"),
        }
        for opt_key in ("text", "disabled", "checked", "parent", "depth"):
            if opt_key in node:
                normalized[opt_key] = node[opt_key]
        mapping[key] = normalized
    return mapping


def diff_a11y_trees(baseline: list[dict[str, Any]], candidate: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a deterministic structural diff between two compact a11y/DOM node lists."""
    base_map = _normalize_tree_map(baseline, "baseline")
    cand_map = _normalize_tree_map(candidate, "candidate")

    base_keys = set(base_map)
    cand_keys = set(cand_map)
    added = sorted(cand_keys - base_keys)
    removed = sorted(base_keys - cand_keys)
    common = sorted(base_keys & cand_keys)

    changed: list[dict[str, Any]] = []
    unchanged = 0
    for key in common:
        bnode = base_map[key]
        cnode = cand_map[key]
        all_fields = sorted(set(bnode) | set(cnode))
        diff_fields = [f for f in all_fields if bnode.get(f) != cnode.get(f)]
        if diff_fields:
            changed.append(
                {
                    "key": key,
                    "fields": diff_fields,
                    "before": {f: bnode.get(f) for f in diff_fields},
                    "after": {f: cnode.get(f) for f in diff_fields},
                }
            )
        else:
            unchanged += 1

    total = len(base_keys | cand_keys)
    similarity = 1.0 if total == 0 else round(unchanged / total, 6)
    exact_match = not added and not removed and not changed
    layout_shift_only = (
        not added
        and not removed
        and bool(changed)
        and all(item["fields"] == ["bounds"] for item in changed)
    )
    return {
        "baseline_nodes": len(base_map),
        "candidate_nodes": len(cand_map),
        "unchanged_nodes": unchanged,
        "added": added,
        "removed": removed,
        "changed": changed,
        "exact_match": exact_match,
        "layout_shift_only": layout_shift_only,
        "similarity": similarity,
    }


def score_layout_diff(
    baseline_image: Any,
    candidate_image: Any,
    baseline_tree: list[dict[str, Any]],
    candidate_tree: list[dict[str, Any]],
    *,
    max_dhash_distance: int = 4,
    min_tree_similarity: float = 0.95,
) -> dict[str, Any]:
    """Score layout parity combining 8x8 dHash distance and structural a11y/DOM tree diff."""
    if isinstance(max_dhash_distance, bool) or not isinstance(max_dhash_distance, int) or not (0 <= max_dhash_distance <= 64):
        raise ValueError(f"max_dhash_distance must be int 0..64, got {max_dhash_distance!r}")
    if isinstance(min_tree_similarity, bool) or not (0.0 <= float(min_tree_similarity) <= 1.0):
        raise ValueError(f"min_tree_similarity must be float 0..1, got {min_tree_similarity!r}")

    hash_before = compute_dhash_8x8(baseline_image)
    hash_after = compute_dhash_8x8(candidate_image)
    distance = dhash_hamming_distance(hash_before, hash_after)
    visual_sim = round(1.0 - (distance / 64.0), 6)
    tree_diff = diff_a11y_trees(baseline_tree, candidate_tree)

    if distance == 0 and tree_diff["exact_match"]:
        verdict = "identical"
    elif distance <= max_dhash_distance and tree_diff["similarity"] >= float(min_tree_similarity):
        verdict = "minor_shift"
    else:
        verdict = "changed"

    digest = hashlib.sha256(
        f"{hash_before}|{hash_after}|{tree_diff['similarity']}|{len(tree_diff['added'])}|{len(tree_diff['removed'])}|{len(tree_diff['changed'])}".encode("utf-8")
    ).hexdigest()
    return {
        "schema": DIFF_SCHEMA,
        "verdict": verdict,
        "passed": verdict in ("identical", "minor_shift"),
        "dhash_before": hash_before,
        "dhash_after": hash_after,
        "hamming_distance": distance,
        "visual_similarity": visual_sim,
        "max_dhash_distance": max_dhash_distance,
        "min_tree_similarity": float(min_tree_similarity),
        "tree_diff": tree_diff,
        "diff_sha256": digest,
    }


def run_cdp_adapter_check(
    target_url: str,
    cfg: dict[str, Any],
    *,
    actions: list[dict[str, Any]] | None = None,
    driver: GuiDriver | None = None,
    out_dir: Path | None = None,
    opt_in: bool = False,
) -> dict[str, Any]:
    """Run focus-free CDP adapter validation, gracefully skipping when Chromium/Playwright absent."""
    host_probe = probe_cdp_host()
    launch_spec = build_cdp_launch_spec(
        target_url,
        cfg,
        browser_path=host_probe["browser_path"] or "chromium",
        opt_in=opt_in,
    )

    if driver is not None:
        trace_report = run_gui_trace(cfg, actions or [], driver, out_dir=out_dir)
        return {
            "schema": ADAPTER_SCHEMA,
            "status": "mock_driver_ok",
            "skipped": False,
            "live_cdp_verified": False,
            "host_probe": host_probe,
            "launch_spec": launch_spec,
            "trace_report": trace_report,
        }

    if not host_probe["playwright_installed"]:
        return {
            "schema": ADAPTER_SCHEMA,
            "status": "skipped_playwright_missing",
            "skipped": True,
            "live_cdp_verified": False,
            "host_probe": host_probe,
            "launch_spec": launch_spec,
        }
    if host_probe["browser_path"] is None:
        return {
            "schema": ADAPTER_SCHEMA,
            "status": "skipped_browser_missing",
            "skipped": True,
            "live_cdp_verified": False,
            "host_probe": host_probe,
            "launch_spec": launch_spec,
        }
    if not opt_in:
        return {
            "schema": ADAPTER_SCHEMA,
            "status": "skipped_opt_in_required",
            "skipped": True,
            "live_cdp_verified": False,
            "host_probe": host_probe,
            "launch_spec": launch_spec,
        }
    return {
        "schema": ADAPTER_SCHEMA,
        "status": "skipped_live_cdp_runner_pending",
        "skipped": True,
        "live_cdp_verified": False,
        "host_probe": host_probe,
        "launch_spec": launch_spec,
    }
