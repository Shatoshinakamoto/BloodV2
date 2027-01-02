#!/usr/bin/env python3
"""Wave N11 upstream `anomalyco/blood` sync (`c60f6ee..cdfa1fa`, 43 commits) & `NXH-W12-01` micro-seal.

Upstream Attribution (MIT License):
  Source repository: https://github.com/anomalyco/blood
  Commit range:      c60f6ee26e8248112e1221ddf864954b28b537f1...cdfa1fa88422522d9c6b3ea11582d169a6e31fe5
  License:           MIT (Copyright anomalyco/blood contributors; Option 1 reuse policy 2027-01-02)

Ported portable security & bounds guards (clean Python stdlib):
  - `#15492` (`208a98cd65a3`): `normalize_symlink_aware_path` resolves symlinks before collapsing `..`,
    keeps missing/unreadable/empty/cyclic links literal, and bounds symlink hops linearly.
  - `#15546` (`af2e47e53287`): `anchor_path_in`, `normalize_path_in`, `path_key_case` anchor Windows
    drive-relative & rooted paths and `parse_arg_u64` rejects empty / `0x+` / `0x-` hex arguments.
  - `#15517` (`5e387b566228`): `validate_gnu_ar_name_scan` bounds cumulative GNU `ar` `//` extended
    name-table scanning (`CWE-400`) and rejects missing/duplicate `//` tables.
  - `#15516` (`2972f6c6de7e`): `validate_elf64_sections_and_comdat` enforces `SHN_LORESERVE` (65280)
    section-count cap, rejects empty / lone-`0x01` COMDAT names, and skips `Section` symbols.
  - `#15504` / `#15547` (`a5624612704d`, `7fbb01f7acd8`): `check_ingest_headroom`,
    `check_materialize_common_headroom`, and `merge_has_atom_room` guard lowered limits, `NIL`,
    and `u64` overflow without underflow.
  - `#15539` (`a71df961bc14`): `can_fold_sqrt_call` and `fold_sqrt_const` gate `math_no_errno`
    `sqrt`/`sqrtf` folding to bodyless, non-convergent, non-variadic `C` `Import` libcalls.

`NXH-W12-01` `nexus-micro` verifier:
  - `verify_micro_seal` checks `<= 3 MiB` (`3_145_728` bytes) for binary inputs and scans symbols
    (directly from a symbol text file or via `llvm-nm` / `nm` / `dumpbin` without a shell) for
    forbidden network imports (`socket`, `connect`, `WSAStartup`, `getaddrinfo`, `WinHttpOpen`,
    `reqwest`, etc.), failing closed on any violation, symlink/reparse point, or missing tool.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable
import math
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
from typing import Any

try:
    from . import slsa_provenance_v1 as _slsa
except ImportError:
    import slsa_provenance_v1 as _slsa

UPSTREAM_REPO = "anomalyco/blood"
UPSTREAM_LICENSE = "MIT"
UPSTREAM_BASE_SHA = "c60f6ee26e8248112e1221ddf864954b28b537f1"
UPSTREAM_HEAD_SHA = "cdfa1fa88422522d9c6b3ea11582d169a6e31fe5"
UPSTREAM_RANGE = f"{UPSTREAM_BASE_SHA}...{UPSTREAM_HEAD_SHA}"

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read", "subprocess.nm_optional"],
    "fails": [
        "symlink_refused",
        "reparse_point_refused",
        "invalid_path",
        "invalid_hex_argument",
        "ar_limit_exceeded",
        "ar_bad_archive",
        "elf_section_cap_exceeded",
        "elf_empty_comdat",
        "linker_limit_exceeded",
        "micro_binary_oversized",
        "micro_net_symbol_forbidden",
        "micro_symbol_tool_missing",
    ],
    "provide": [
        "audit.upstream_n11",
        "guard.symlink_aware_path_15492",
        "guard.anchor_path_and_hex_15546",
        "guard.gnu_ar_name_scan_15517",
        "guard.elf64_sections_comdat_15516",
        "guard.linker_headroom_15504_15547",
        "guard.math_no_errno_sqrt_15539",
        "gate.micro_seal_nxh_w12_01",
    ],
}

VALID_STATUSES = frozenset({"ported", "already-solved", "skipped"})

# Complete 43-commit classification ledger for anomalyco/blood c60f6ee..cdfa1fa (MIT).
UPSTREAM_N11_LEDGER: tuple[dict[str, str], ...] = (
    {
        "index": "001",
        "sha": "83448cfc126fedd33780443a06904eada6a6a8d5",
        "pr": "#15466",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/opt): check both symbol tables for fresh names (#15466)",
        "reason": "Blood backend/opt fresh-name collision check; no Blood SSA optimizer in bv2emit.",
    },
    {
        "index": "002",
        "sha": "c380379fb4b0a5dc7c6d89accc7c1cd3ebfd9630",
        "pr": "#15493",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/opt): require generic address space in four checks (#15493)",
        "reason": "Blood backend/opt address-space check; no pointer addrspace optimizer in bv2emit.",
    },
    {
        "index": "003",
        "sha": "2725d266a196c408f772c6db55f209ca94efc4d3",
        "pr": "#15376",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(ui): cache wrapped host text lines with tail-append rewind (#15376)",
        "reason": "pkg/ui text-wrap caching optimization; not present in bv2emit.",
    },
    {
        "index": "004",
        "sha": "1fa9dbf8431d95e611499e1bf3d22650545bb27d",
        "pr": "#15497",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(ui): index mismatched field stop cache suffix (#15497)",
        "reason": "pkg/ui stop-cache optimization; not present in bv2emit.",
    },
    {
        "index": "005",
        "sha": "123a7f050066005b59ca572830cc0f9f6198fd3e",
        "pr": "#15468",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(bsqlite): probe indexes for IN/OR mutations (#15468)",
        "reason": "pkg/bsqlite mutation index probing; not present in bv2emit.",
    },
    {
        "index": "006",
        "sha": "013b9a6f44fd4ec104ca7baa0bef0465547e4e9b",
        "pr": "#14230",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(prove): skip join snapshots for empty exit blocks (#14230)",
        "reason": "compiler/prove join snapshot optimization; not present in bv2emit.",
    },
    {
        "index": "007",
        "sha": "f93db56615efa3e22141bd3b91b0ab8ab3dce45f",
        "pr": "#15503",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(drive): preserve inline-test mode on BranchGreen edits (#15503)",
        "reason": "compiler/drive BranchGreen inline-test mode handling; not present in bv2emit.",
    },
    {
        "index": "008",
        "sha": "c4dbca12d0285905d28d723f2c5269a6cde78e1b",
        "pr": "#15499",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(tools/bb,bbtool): fix comment path and elapsed rounding (#15499)",
        "reason": "tools/bb and tools/bbtool comment path and elapsed rounding; not in bv2emit.",
    },
    {
        "index": "009",
        "sha": "2c1b6c6869cab1d0a3d96cc212e47023914c0c95",
        "pr": "#15501",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(linker/host): reuse std.path.normalize_in (#15501)",
        "reason": "Blood linker/host refactor; path normalization lives under #15492/#15546 here.",
    },
    {
        "index": "010",
        "sha": "a5624612704df576a3d9c541ae6f151561e19789",
        "pr": "#15504",
        "status": "ported",
        "license": "MIT",
        "title": "fix(linker/core): guard Graph atom and symbol limit checks (#15504)",
        "reason": "Ported check_ingest_headroom & check_materialize_common_headroom (no underflow, NIL cap).",
    },
    {
        "index": "011",
        "sha": "d3f65a5ed2319171927f4ecb103f443235c4a7ea",
        "pr": "#15505",
        "status": "skipped",
        "license": "MIT",
        "title": "docs(linker/incr): inline private const values in pub docs (#15505)",
        "reason": "Documentation-only tweak in Blood linker/incr; not present in bv2emit.",
    },
    {
        "index": "012",
        "sha": "de665ae47e2a8b60713d6c10c04b88b111f8726a",
        "pr": "#15506",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(backend/obj): reuse std.u32.MAX_U64 in macho64 (#15506)",
        "reason": "Blood macho64 constant reuse refactor; no Mach-O emitter in bv2emit.",
    },
    {
        "index": "013",
        "sha": "5eae8e0ce2666fcba46a52dc1bb2f134c05f4bcc",
        "pr": "#15508",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/ll): hide synthesized ctor/dtor globals in import (#15508)",
        "reason": "Blood backend/ll ctor/dtor global visibility; no LLVM IR importer in bv2emit.",
    },
    {
        "index": "014",
        "sha": "1a047201455391ad1f13cc2d1fb26308397666e7",
        "pr": "#15500",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(backend/opt): reuse load_u32_be and test PGO flushes (#15500)",
        "reason": "Blood backend/opt refactor and PGO flush test; not present in bv2emit.",
    },
    {
        "index": "015",
        "sha": "741597bfcb3f48185be03052ffd48ced274e4541",
        "pr": "#15518",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/ll): prefer zeroext over signext on params (#15518)",
        "reason": "Blood LLVM parameter attribute import preference; not present in bv2emit.",
    },
    {
        "index": "016",
        "sha": "9a554e73f61f29c0dbf0cf571e511d77077ce74a",
        "pr": "#15519",
        "status": "skipped",
        "license": "MIT",
        "title": "test(tools/ldoracle): validate stripped wasm and dylib cmds (#15519)",
        "reason": "Test-only change in tools/ldoracle; not present in bv2emit.",
    },
    {
        "index": "017",
        "sha": "ca58d888d8cc873f4a5b4a4592684cccb5e52115",
        "pr": "#15049",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(prove): track ByPlace borrows in variant_init_call_info (#15049)",
        "reason": "Blood borrow-prover ByPlace tracking; not present in bv2emit.",
    },
    {
        "index": "018",
        "sha": "321f71f230633ab789b8e0e49b7e087f06dfd7cd",
        "pr": "#15525",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(ui): reset Membership.index on unrouted mark_paths (#15525)",
        "reason": "pkg/ui mark_paths state reset; not present in bv2emit.",
    },
    {
        "index": "019",
        "sha": "208a98cd65a3bca2d29ba13639abff1547cffa40",
        "pr": "#15492",
        "status": "ported",
        "license": "MIT",
        "title": "fix(tools/bb): resolve symlinks before collapsing dotdot (#15492)",
        "reason": "Ported normalize_symlink_aware_path resolving symlinks before collapsing '..' (max hops).",
    },
    {
        "index": "020",
        "sha": "5115d100b354deb7cea03bbf8eed22a9c6ca06a6",
        "pr": "#15524",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(ui): keep macOS deferred reveal on min-sized Window.open (#15524)",
        "reason": "pkg/ui macOS window reveal behavior; not present in bv2emit.",
    },
    {
        "index": "021",
        "sha": "88739b560964623b5404d7b2cfe372e8697cd068",
        "pr": "#15522",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(tree_sitter): split tree.blood into tree/ files (#15522)",
        "reason": "pkg/tree_sitter file split refactor; not present in bv2emit.",
    },
    {
        "index": "022",
        "sha": "b5d26e60d8251df58d6150bf6c3e98855079861d",
        "pr": "#15512",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(rewrite): scope --in to package dependency closure (#15512)",
        "reason": "blood rewrite dependency-closure scoping; not present in bv2emit.",
    },
    {
        "index": "023",
        "sha": "7a83363aa3ef50f92795d049eaad0733b68fb61b",
        "pr": "#15527",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(lua): split types.blood into flat runtime modules (#15527)",
        "reason": "pkg/lua file split refactor; not present in bv2emit.",
    },
    {
        "index": "024",
        "sha": "cde83f31aacc4e85838d2a6799ba5f87b24d5f67",
        "pr": "#15502",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/opt): avoid thin global collisions, hash space (#15502)",
        "reason": "Blood backend/opt thin global hashing; not present in bv2emit.",
    },
    {
        "index": "025",
        "sha": "8ee8277f50c051892b308c9d3da6841b891734bd",
        "pr": "#15473",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(drive_core): remove stale workspace slot in place on EXDEV (#15473)",
        "reason": "compiler/drive_core workspace EXDEV cleanup; not present in bv2emit.",
    },
    {
        "index": "026",
        "sha": "39f05a06ff752e8223474ab9c1c95d48e20c60a0",
        "pr": "#15479",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(drive): keep primary cache rejection on fallback failure (#15479)",
        "reason": "compiler/drive cache fallback error preservation; not present in bv2emit.",
    },
    {
        "index": "027",
        "sha": "77b553dfacdee7f9f95eb2ced461676bc52028df",
        "pr": "#15481",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(audio): vectorize MonoResampler ring dot with f64x4 (#15481)",
        "reason": "pkg/audio SIMD optimization; not present in bv2emit.",
    },
    {
        "index": "028",
        "sha": "5d461abcf279abc153eb29f258d4e9aade843fc4",
        "pr": "#15532",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(check): require linear non-interior_mut objc block holders (#15532)",
        "reason": "Blood typechecker Objective-C block linearity rule; not present in bv2emit.",
    },
    {
        "index": "029",
        "sha": "fdd0cd2fb603b958f820b4fc7756bbfa1febd00c",
        "pr": "#15536",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(backend): reuse std max and saturating u64 math (#15536)",
        "reason": "Blood backend helper reuse refactor; not present in bv2emit.",
    },
    {
        "index": "030",
        "sha": "a718a345d45521258398158ef5a0a792018ace85",
        "pr": "#15537",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(tools/bld): share incremental head open/finish (#15537)",
        "reason": "tools/bld incremental head refactor; not present in bv2emit.",
    },
    {
        "index": "031",
        "sha": "a71df961bc14f99c907a1dde6a0aad03dab33f9c",
        "pr": "#15539",
        "status": "ported",
        "license": "MIT",
        "title": "fix(backend/ll): guard sqrt/sqrtf fold on math_no_errno (#15539)",
        "reason": "Ported can_fold_sqrt_call & fold_sqrt_const requiring bodyless non-convergent C Import.",
    },
    {
        "index": "032",
        "sha": "7567506d521e4c8bfd831553083a22ea2309e524",
        "pr": "#15189",
        "status": "skipped",
        "license": "MIT",
        "title": "perf(codegen,llvm): pass read closure params as { ptr, ptr } (#15189)",
        "reason": "Blood LLVM closure ABI optimization; not present in bv2emit.",
    },
    {
        "index": "033",
        "sha": "84af69d927a1d66fa4f74da246017a2b183a6204",
        "pr": "#15531",
        "status": "skipped",
        "license": "MIT",
        "title": "feat(bench): expand verb matrix across emit kinds and flags (#15531)",
        "reason": "Upstream bench harness expansion; not present in bv2emit.",
    },
    {
        "index": "034",
        "sha": "68f2294afab8c324eb749330f0d7cfddb9175d9f",
        "pr": "#15540",
        "status": "skipped",
        "license": "MIT",
        "title": "test(rt): use scoped fork in injected steal-unwind test (#15540)",
        "reason": "std/rt test-only fork scoping update; not present in bv2emit.",
    },
    {
        "index": "035",
        "sha": "52677849e06034264955848eab74d07360307661",
        "pr": "#15510",
        "status": "skipped",
        "license": "MIT",
        "title": "test(own): update view-param Option match probe (#15510)",
        "reason": "Ownership test probe update; not present in bv2emit.",
    },
    {
        "index": "036",
        "sha": "2972f6c6de7ea28d99802d8bb8e386957483317d",
        "pr": "#15516",
        "status": "ported",
        "license": "MIT",
        "title": "fix(backend/obj): guard ELF64 section cap and COMDAT sigs (#15516)",
        "reason": "Ported validate_elf64_sections_and_comdat (SHN_LORESERVE cap, empty/0x01 COMDAT, skip Section).",
    },
    {
        "index": "037",
        "sha": "5e387b5662287659c7e7c55e38439dbc4f82ceb6",
        "pr": "#15517",
        "status": "ported",
        "license": "MIT",
        "title": "fix(linker/ar): bound cumulative GNU name scan in parse (#15517)",
        "reason": "Ported validate_gnu_ar_name_scan with cumulative // scan budget (CWE-400) and missing-// check.",
    },
    {
        "index": "038",
        "sha": "7fe0ae4925ccd31229fb994df03cfd70908fd9f8",
        "pr": "#15554",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(xz): flatten pkg/xz/xz/ into pkg/xz/ (#15554)",
        "reason": "pkg/xz directory flatten refactor; not present in bv2emit.",
    },
    {
        "index": "039",
        "sha": "af2e47e53287e5fbd4e1c3e7be592b63993b78c2",
        "pr": "#15546",
        "status": "ported",
        "license": "MIT",
        "title": "fix(tools/bb): anchor path keys and reject 0x+ hex args (#15546)",
        "reason": "Ported anchor_path_in, path_key_case, and parse_arg_u64 rejecting empty/0x+/0x- hex.",
    },
    {
        "index": "040",
        "sha": "7fbb01f7acd8aeea76687f16ca98bb1cc8b77aab",
        "pr": "#15547",
        "status": "ported",
        "license": "MIT",
        "title": "fix(linker/core,elf): guard symbol and merge atom headroom (#15547)",
        "reason": "Ported merge_has_atom_room guarding lowered limits, NIL, and u64 overflow + ELF sym cap.",
    },
    {
        "index": "041",
        "sha": "2a95adfb241aa37e7619e7f0349c84b0dcb8eeec",
        "pr": "#15548",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(linker/incr,macho): reuse std digit_value and MAX_U64 (#15548)",
        "reason": "Blood linker/incr and macho refactor; not present in bv2emit.",
    },
    {
        "index": "042",
        "sha": "068ffb505e9e3338d54b7acf1c12d3a768f039e3",
        "pr": "#15551",
        "status": "skipped",
        "license": "MIT",
        "title": "fix(backend/opt): require generic space in devirt and bounds (#15551)",
        "reason": "Blood backend/opt devirt/bounds addrspace check; not present in bv2emit.",
    },
    {
        "index": "043",
        "sha": "cdfa1fa88422522d9c6b3ea11582d169a6e31fe5",
        "pr": "#15552",
        "status": "skipped",
        "license": "MIT",
        "title": "refactor(backend/ir,opt): reuse std max and saturating_mul (#15552)",
        "reason": "Blood backend/ir,opt helper reuse refactor; not present in bv2emit.",
    },
)

# Constants matching upstream anomalyco/blood (MIT).
MAX_SYMLINK_HOPS = 40
MAX_ABSOLUTE_SYMLINK_HOPS = 256
AR_MAGIC = b"!<arch>\n"
AR_THIN_MAGIC = b"!<thin>\n"
AR_HEADER_LEN = 60
AR_MAX_INDEX_BYTES = 128 * 1024 * 1024
AR_MAX_THIN_NAME_SCAN_BYTES = 64 * 1024 * 1024
AR_MAX_NAME_BYTES = 4096
AR_MAX_MEMBERS = 65536
SHN_LORESERVE = 65280
LINKER_NIL_U32 = 0xFFFFFFFF
U64_MAX = (1 << 64) - 1

# NXH-W12-01 nexus-micro binary seal constants.
MAX_MICRO_BINARY_BYTES = 3 * 1024 * 1024  # 3 MiB
MAX_SYMBOLS_FILE_BYTES = 16 * 1024 * 1024
BINARY_EXTENSIONS = frozenset({".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".obj", ".a", ".elf", ".wasm"})
BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"!<arch>\n",
    b"\x00asm",
)

FORBIDDEN_NET_SYMBOLS: frozenset[str] = frozenset(
    {
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "accept4",
        "send",
        "sendto",
        "sendmsg",
        "recv",
        "recvfrom",
        "recvmsg",
        "getaddrinfo",
        "getnameinfo",
        "gethostbyname",
        "gethostbyaddr",
        "WSAStartup",
        "WSASocketA",
        "WSASocketW",
        "WSAConnect",
        "WSASend",
        "WSARecv",
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpSendRequest",
        "InternetOpenA",
        "InternetOpenW",
        "InternetConnectA",
        "InternetConnectW",
        "reqwest",
        "curl_easy_init",
        "curl_easy_perform",
        "SSL_connect",
        "tls_handshake",
        "ureq",
    }
)

_HEX_DIGITS_RE = re.compile(r"^[0-9a-fA-F]+\Z")
_DEC_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_NM_BSD_LINE_RE = re.compile(r"^(?:[0-9a-fA-F]{4,}\s+)?[A-Za-z?]\s+(\S+)\s*\Z")
_NM_POSIX_LINE_RE = re.compile(r"^(\S+)\s+[A-Za-z?](?:\s+[0-9a-fA-F]+(?:\s+[0-9a-fA-F]+)?)?\s*\Z")
_FORBIDDEN_CRATE_RE = re.compile(
    r"(?:^|::|[^A-Za-z0-9_])(?:reqwest|WinHttpOpen|WinHttpConnect|WinHttpSendRequest|"
    r"WSAStartup|WSASocket[AW]?|WSAConnect|getaddrinfo|InternetOpen[AW]|curl_easy_(?:init|perform)|"
    r"SSL_connect)(?:$|::|[^A-Za-z0-9_])"
)
_RUST_MANGLED_REQWEST_RE = re.compile(r"(?:_ZN|_RNv).*?reqwest")


class GnuArError(ValueError):
    """Typed error matching upstream `linker/ar` failure kinds."""

    def __init__(self, kind: str, detail: str, offset: int = 0) -> None:
        super().__init__(f"{kind} at offset {offset}: {detail}")
        self.kind = kind
        self.detail = detail
        self.offset = offset


def _check_no_nul(text: str, label: str) -> None:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be a string")
    if "\x00" in text:
        raise ValueError(f"{label} contains NUL byte")


def _check_flavor(flavor: str) -> None:
    if flavor not in ("posix", "windows"):
        raise ValueError(f"unsupported path flavor: {flavor!r}")


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _is_sep(ch: str, flavor: str) -> bool:
    return ch == "/" if flavor == "posix" else (ch == "/" or ch == "\\")


def _primary_sep(flavor: str) -> str:
    return "/" if flavor == "posix" else "\\"


def _split_windows_root(path: str) -> tuple[str, str, bool]:
    """Return `(root_prefix, rest, is_drive_relative)` for a Windows path."""
    if path.startswith("\\\\") or path.startswith("//"):
        norm = path.replace("/", "\\")
        stripped = norm[2:]
        parts = [p for p in stripped.split("\\") if p]
        if len(parts) >= 2:
            root = f"\\\\{parts[0]}\\{parts[1]}\\"
            rest = "\\".join(parts[2:])
            return root, rest, False
        return "\\\\", stripped, False
    if _WIN_DRIVE_RE.match(path):
        drive = path[:2]
        if len(path) >= 3 and path[2] in ("\\", "/"):
            return drive + "\\", path[3:], False
        return drive, path[2:], True
    if path.startswith("\\") or path.startswith("/"):
        return "\\", path[1:], False
    return "", path, False


def trim_dir_in(flavor: str, path: str) -> str:
    """Trim trailing directory separators while preserving root prefixes (#15492/#15546)."""
    _check_flavor(flavor)
    _check_no_nul(path, "path")
    if not path:
        return ""
    if flavor == "posix":
        trimmed = path.rstrip("/")
        return "/" if not trimmed else trimmed
    if len(path) == 3 and _WIN_DRIVE_RE.match(path) and path[2] in ("\\", "/"):
        return path[:2] + "\\"
    if path in ("\\", "/"):
        return "\\"
    end = len(path)
    while end > 0 and path[end - 1] in ("\\", "/"):
        end -= 1
    if end == 0:
        return "\\"
    if end == 2 and _WIN_DRIVE_RE.match(path) and len(path) > 2:
        return path[:2] + "\\"
    return path[:end]


def anchor_path_in(flavor: str, cwd: str, raw: str) -> str:
    """Anchor `raw` against `cwd`, handling Windows drive-relative and rooted paths (#15546)."""
    _check_flavor(flavor)
    _check_no_nul(cwd, "cwd")
    _check_no_nul(raw, "raw")
    trimmed = trim_dir_in(flavor, raw)
    if not trimmed:
        return trim_dir_in(flavor, cwd) if cwd else "."
    if flavor == "posix":
        if trimmed.startswith("/"):
            return trimmed
        if not cwd:
            return trimmed
        cwd_t = trim_dir_in("posix", cwd)
        return f"/{trimmed}" if cwd_t == "/" else f"{cwd_t}/{trimmed}"

    root, rest, is_drive_rel = _split_windows_root(trimmed)
    if root and not is_drive_rel:
        if root == "\\":
            if cwd and _WIN_DRIVE_RE.match(cwd):
                return f"{cwd[:2]}{trimmed}"
            return trimmed
        return trimmed
    if is_drive_rel:
        if cwd and _WIN_DRIVE_RE.match(cwd) and _ascii_lower(cwd[0]) == _ascii_lower(root[0]):
            cwd_t = trim_dir_in("windows", cwd)
            if not rest:
                return cwd_t
            return cwd_t + rest if cwd_t.endswith("\\") else f"{cwd_t}\\{rest}"
        return trimmed
    if not cwd:
        return trimmed
    cwd_t = trim_dir_in("windows", cwd)
    return cwd_t + trimmed if cwd_t.endswith("\\") else f"{cwd_t}\\{trimmed}"


def _split_root_and_parts(flavor: str, path: str) -> tuple[str, list[str]]:
    if flavor == "posix":
        if path.startswith("/"):
            return "/", [p for p in path.split("/") if p]
        return "", [p for p in path.split("/") if p]
    root, rest, is_drive_rel = _split_windows_root(path)
    parts = [p for p in rest.replace("/", "\\").split("\\") if p]
    if is_drive_rel:
        return root, parts
    return root, parts


def _join_root_and_parts(flavor: str, root: str, parts: list[str]) -> str:
    sep = _primary_sep(flavor)
    body = sep.join(parts)
    if not root:
        return body if body else "."
    if flavor == "windows" and len(root) == 2 and root[1] == ":":
        return f"{root}{body}"
    if root.endswith(sep):
        return f"{root}{body}" if body else (root if (flavor == "posix" or len(root) <= 3 or root.endswith("\\")) else root)
    return f"{root}{body}"


def normalize_path_in(flavor: str, path: str) -> str:
    """Lexically normalize `.`, `..`, and redundant separators (#15546)."""
    _check_flavor(flavor)
    _check_no_nul(path, "path")
    if not path:
        return "."
    root, parts = _split_root_and_parts(flavor, path)
    is_abs = bool(root) and not (flavor == "windows" and len(root) == 2 and root[1] == ":")
    stack: list[str] = []
    for part in parts:
        if part == ".":
            continue
        if part == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif not is_abs:
                stack.append("..")
            continue
        stack.append(part)
    if flavor == "windows" and root.endswith("\\") and len(root) == 3 and not stack:
        return root
    return _join_root_and_parts(flavor, root, stack)


def path_key_case(flavor: str, cwd: str, path: str, case_mode: str = "sensitive") -> str:
    """Anchor and normalize a path key with optional ASCII case folding (#15546)."""
    if case_mode not in ("sensitive", "fold_ascii"):
        raise ValueError(f"unsupported case_mode: {case_mode!r}")
    joined = anchor_path_in(flavor, cwd, path)
    norm = normalize_path_in(flavor, joined)
    return _ascii_lower(norm) if case_mode == "fold_ascii" else norm


def parse_arg_u64(s: str) -> int:
    """Parse CLI u64 decimal/hex argument, rejecting empty, `0x+`, and `0x-` forms (#15546)."""
    if not isinstance(s, str) or not s:
        raise ValueError(f"invalid integer argument {s!r}")
    if len(s) >= 2 and s[0] == "0" and s[1] in ("x", "X"):
        if len(s) == 2 or s[2] in ("+", "-"):
            raise ValueError(f"invalid hex argument {s!r}")
        digits = s[2:]
        if not _HEX_DIGITS_RE.fullmatch(digits):
            raise ValueError(f"invalid hex argument {s!r}")
        val = int(digits, 16)
        if val > U64_MAX:
            raise ValueError(f"hex argument out of u64 range: {s!r}")
        return val
    if s.startswith("-"):
        digits = s[1:]
        if not digits or not _DEC_DIGITS_RE.fullmatch(digits):
            raise ValueError(f"invalid integer argument {s!r}")
        mag = int(digits, 10)
        if mag > (1 << 63):
            raise ValueError(f"integer argument out of i64 range: {s!r}")
        return (-mag) & U64_MAX
    if not _DEC_DIGITS_RE.fullmatch(s):
        raise ValueError(f"invalid integer argument {s!r}")
    val = int(s, 10)
    if val > U64_MAX:
        raise ValueError(f"integer argument out of u64 range: {s!r}")
    return val


def _os_read_link_safe(path: str) -> str | None:
    try:
        st = os.lstat(path)
        if not stat.S_ISLNK(st.st_mode):
            return None
        return os.readlink(path)
    except OSError:
        return None


def normalize_symlink_aware_path(
    cwd: str,
    path: str,
    *,
    flavor: str = "posix",
    case_mode: str = "sensitive",
    read_link: Callable[[str], str | None] | None = None,
    max_hops: int = MAX_SYMLINK_HOPS,
) -> str:
    """Resolve symlinks before collapsing `.`/`..`, keeping unreadable/cyclic links literal (#15492).

    Mitigates symlink-plus-dotdot path canonicalization confusion without exponential traversal.
    """
    _check_flavor(flavor)
    _check_no_nul(cwd, "cwd")
    _check_no_nul(path, "path")
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not (0 <= max_hops <= MAX_ABSOLUTE_SYMLINK_HOPS):
        raise ValueError(f"max_hops must be int in 0..{MAX_ABSOLUTE_SYMLINK_HOPS}")
    if case_mode not in ("sensitive", "fold_ascii"):
        raise ValueError(f"unsupported case_mode: {case_mode!r}")

    link_reader = _os_read_link_safe if read_link is None else read_link
    anchored = anchor_path_in(flavor, cwd, trim_dir_in(flavor, path))
    if not anchored:
        anchored = "."

    root, init_parts = _split_root_and_parts(flavor, anchored)
    is_abs = bool(root) and not (flavor == "windows" and len(root) == 2 and root[1] == ":")
    stack: list[str] = []
    pending: deque[tuple[str, str]] = deque(("_TOKEN", part) for part in init_parts)
    active: set[str] = set()
    hops = 0
    follow = True

    while pending:
        kind, value = pending.popleft()
        if kind == "_EXIT":
            active.discard(value)
            continue
        seg = value
        if seg == ".":
            continue
        if seg == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif not is_abs:
                stack.append("..")
            continue
        if follow:
            cand = _join_root_and_parts(flavor, root, [*stack, seg])
            try:
                target = link_reader(cand)
            except (OSError, ValueError):
                target = None
            if target is not None and target != "":
                _check_no_nul(target, "symlink_target")
                if cand in active or hops >= max_hops:
                    follow = False
                    stack.append(seg)
                    continue
                hops += 1
                active.add(cand)
                t_root, t_parts = _split_root_and_parts(flavor, target)
                t_is_abs = bool(t_root) and not (flavor == "windows" and len(t_root) == 2 and t_root[1] == ":")
                if t_is_abs:
                    root = t_root
                    is_abs = True
                    stack = []
                pending.appendleft(("_EXIT", cand))
                for t_seg in reversed(t_parts):
                    pending.appendleft(("_TOKEN", t_seg))
                continue
        stack.append(seg)

    normalized = _join_root_and_parts(flavor, root, stack)
    return _ascii_lower(normalized) if case_mode == "fold_ascii" else normalized


def _parse_ar_decimal(field: bytes, offset: int, kind: str) -> int:
    stripped = field.strip()
    if not stripped or not all(48 <= b <= 57 for b in stripped):
        raise GnuArError(kind, f"invalid decimal field {field!r}", offset)
    return int(stripped.decode("ascii"))


def _decode_gnu_ext_name(
    raw: bytes,
    strtab: tuple[int, int] | None,
    trimmed_name: bytes,
    hdr_off: int,
    max_name_scan: int,
    scanned: int,
) -> tuple[bytes, int]:
    if strtab is None:
        raise GnuArError("BadName", "extended filename without '//' table", hdr_off)
    rel_bytes = trimmed_name[1:]
    if not rel_bytes or not all(48 <= b <= 57 for b in rel_bytes):
        raise GnuArError("BadName", f"invalid extended name offset {trimmed_name!r}", hdr_off)
    rel = int(rel_bytes.decode("ascii"))
    tab_off, tab_len = strtab
    if rel >= tab_len:
        raise GnuArError("BadName", f"extended name offset {rel} past '//' length {tab_len}", hdr_off)
    rem = max_name_scan - scanned
    if rem <= 0:
        raise GnuArError("LimitExceeded", "cumulative GNU extended name scan budget exhausted", hdr_off)
    start = tab_off + rel
    tab_end = tab_off + tab_len
    scan_end = min(tab_end, start + rem)
    hit = raw.find(b"/\n", start, scan_end)
    if hit == -1:
        if tab_end - start > rem:
            raise GnuArError("LimitExceeded", "cumulative GNU extended name scan budget exhausted", hdr_off)
        raise GnuArError("BadName", "unterminated GNU extended name in '//' table", hdr_off)
    name_bytes = raw[start:hit]
    if not name_bytes or b"\x00" in name_bytes or b"\n" in name_bytes:
        raise GnuArError("BadName", "invalid GNU extended name bytes", hdr_off)
    consumed = (hit - start) + 2
    return name_bytes, scanned + consumed


def validate_gnu_ar_name_scan(
    raw: bytes,
    *,
    max_index_bytes: int = AR_MAX_INDEX_BYTES,
    max_name_scan: int = AR_MAX_INDEX_BYTES,
    max_members: int = AR_MAX_MEMBERS,
) -> dict[str, Any]:
    """Parse Unix `ar` archive and enforce cumulative GNU `//` name-scan cap (#15517, CWE-400)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise GnuArError("BadMagic", "archive input must be bytes", 0)
    data = bytes(raw)
    if data.startswith(AR_THIN_MAGIC):
        raise GnuArError("ThinUnsupported", "thin archives are not supported", 0)
    if not data.startswith(AR_MAGIC):
        raise GnuArError("BadMagic", "missing !<arch>\\n magic", 0)
    for val, lbl in ((max_index_bytes, "max_index_bytes"), (max_name_scan, "max_name_scan"), (max_members, "max_members")):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{lbl} must be a non-negative integer")

    total = len(data)
    pos = len(AR_MAGIC)
    strtab: tuple[int, int] | None = None
    seen_symtab = False
    seen_sym64 = False
    seen_strtab = False
    index_bytes = len(AR_MAGIC)
    scanned = 0
    member_names: list[str] = []

    while pos < total:
        if total - pos < AR_HEADER_LEN:
            raise GnuArError("Truncated", "truncated archive member header", pos)
        hdr = data[pos : pos + AR_HEADER_LEN]
        if hdr[58:60] != b"`\n":
            raise GnuArError("BadHeader", "invalid archive header trailer", pos)
        name_field = hdr[0:16]
        size = _parse_ar_decimal(hdr[48:58], pos, "BadHeader")
        body_off = pos + AR_HEADER_LEN
        if size > total - body_off:
            raise GnuArError("Truncated", "archive member body extends past EOF", pos)
        padded_size = size + (size & 1)
        next_pos = body_off + padded_size
        trimmed = name_field.rstrip(b" ")

        if trimmed in (b"/", b"/SYM64/", b"//"):
            if member_names:
                raise GnuArError("BadHeader", "special member appeared after regular member", pos)
            if index_bytes + AR_HEADER_LEN + padded_size > max_index_bytes:
                raise GnuArError("LimitExceeded", "leading archive index exceeds limit", pos)
            index_bytes += AR_HEADER_LEN + padded_size
            if trimmed == b"/":
                if seen_symtab:
                    raise GnuArError("DuplicateSpecial", "duplicate '/' symtab member", pos)
                seen_symtab = True
            elif trimmed == b"/SYM64/":
                if seen_sym64:
                    raise GnuArError("DuplicateSpecial", "duplicate '/SYM64/' member", pos)
                seen_sym64 = True
            else:
                if seen_strtab:
                    raise GnuArError("DuplicateSpecial", "duplicate '//' string table member", pos)
                seen_strtab = True
                strtab = (body_off, size)
        else:
            if len(member_names) >= max_members:
                raise GnuArError("LimitExceeded", "archive member count exceeds limit", pos)
            if trimmed.startswith(b"/") and len(trimmed) >= 2 and all(48 <= b <= 57 for b in trimmed[1:]):
                mname, scanned = _decode_gnu_ext_name(data, strtab, trimmed, pos, max_name_scan, scanned)
                member_names.append(mname.decode("utf-8", errors="replace"))
            else:
                if b"\x00" in trimmed:
                    raise GnuArError("BadName", "inline archive member name contains NUL", pos)
                clean = trimmed[:-1] if trimmed.endswith(b"/") else trimmed
                if not clean:
                    raise GnuArError("BadName", "empty inline archive member name", pos)
                member_names.append(clean.decode("utf-8", errors="replace"))

        pos = next_pos

    return {
        "ok": True,
        "member_names": member_names,
        "member_count": len(member_names),
        "scanned_bytes": scanned,
        "max_name_scan": max_name_scan,
        "strtab_len": 0 if strtab is None else strtab[1],
    }


def validate_elf64_sections_and_comdat(
    section_count: int,
    *,
    comdat_names: list[str] | tuple[str, ...] = (),
    emit_addrsig: bool = True,
    symbols: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Enforce ELF64 `SHN_LORESERVE` section cap, COMDAT signature checks, and Section-sym skip (#15516)."""
    if isinstance(section_count, bool) or not isinstance(section_count, int) or section_count < 0:
        raise ValueError("section_count must be a non-negative integer")
    if section_count >= SHN_LORESERVE:
        raise ValueError("too many ELF sections")

    fixed_sections = 6 if emit_addrsig else 5
    shnum = section_count + fixed_sections
    if shnum >= SHN_LORESERVE:
        raise ValueError("too many ELF sections")

    if isinstance(comdat_names, (str, bytes)):
        raise ValueError("comdat_names must be a sequence of strings")

    validated_comdats: list[str] = []
    for gn in comdat_names:
        if not isinstance(gn, str):
            raise ValueError("COMDAT group name must be a string")
        if "\x00" in gn:
            raise ValueError("COMDAT group name contains NUL byte")
        if not gn or (len(gn) == 1 and ord(gn[0]) == 1):
            raise ValueError("COMDAT group name is empty")
        validated_comdats.append(gn)

    resolved_signatures: dict[str, dict[str, Any]] = {}
    if symbols is not None:
        sym_table = [dict(s) for s in symbols]
        orig_index: dict[str, int] = {}
        for idx, sym in enumerate(sym_table):
            sname = sym.get("name", "")
            skind = sym.get("kind", "")
            if skind != "Section" and sname not in orig_index:
                orig_index[sname] = idx
        for gn in validated_comdats:
            if gn in orig_index:
                found_idx = orig_index[gn]
                resolved_signatures[gn] = {"index": found_idx, "synthesized": False, "kind": sym_table[found_idx].get("kind")}
            else:
                new_idx = len(sym_table)
                sym_table.append({"name": gn, "kind": "NoType"})
                orig_index[gn] = new_idx
                resolved_signatures[gn] = {"index": new_idx, "synthesized": True, "kind": "NoType"}

    return {
        "ok": True,
        "user_sections": section_count,
        "total_shnum": shnum,
        "shn_loreserve_limit": SHN_LORESERVE,
        "comdat_count": len(validated_comdats),
        "resolved_signatures": resolved_signatures,
    }


def _check_u64(val: int, label: str) -> None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > U64_MAX:
        raise ValueError(f"{label} must be u64 in 0..{U64_MAX}")


def check_ingest_headroom(
    current_count: int,
    incoming_count: int,
    max_limit: int,
    *,
    kind: str = "atom",
    nil_sentinel: int = LINKER_NIL_U32,
) -> dict[str, Any]:
    """Guard Graph/ELF atom and symbol ingest counts without underflow (#15504/#15547)."""
    if kind not in ("atom", "symbol"):
        raise ValueError(f"unsupported headroom kind: {kind!r}")
    _check_u64(current_count, "current_count")
    _check_u64(incoming_count, "incoming_count")
    _check_u64(max_limit, "max_limit")
    _check_u64(nil_sentinel, "nil_sentinel")
    if nil_sentinel < 1:
        raise ValueError("nil_sentinel must be >= 1")
    cap = min(max_limit, nil_sentinel - 1)
    if current_count > cap or incoming_count > cap - current_count:
        raise ValueError(f"total {kind} count exceeds limit")
    return {
        "ok": True,
        "kind": kind,
        "current": current_count,
        "incoming": incoming_count,
        "effective_cap": cap,
        "resulting_count": current_count + incoming_count,
    }


def check_materialize_common_headroom(
    current_atoms: int,
    max_total_atoms: int,
    *,
    nil_sentinel: int = LINKER_NIL_U32,
) -> bool:
    """Return True iff materializing one common atom stays under limit and NIL (#15504)."""
    _check_u64(current_atoms, "current_atoms")
    _check_u64(max_total_atoms, "max_total_atoms")
    _check_u64(nil_sentinel, "nil_sentinel")
    return current_atoms < max_total_atoms and current_atoms < nil_sentinel


def merge_has_atom_room(
    cur_atoms: int,
    buckets: int,
    max_atoms: int,
    *,
    nil_sentinel: int = LINKER_NIL_U32,
) -> bool:
    """Return True iff one more merged bucket atom fits within `max_atoms` and below NIL (#15547)."""
    _check_u64(cur_atoms, "cur_atoms")
    _check_u64(buckets, "buckets")
    _check_u64(max_atoms, "max_atoms")
    _check_u64(nil_sentinel, "nil_sentinel")
    cap = min(max_atoms, nil_sentinel)
    return cur_atoms < cap and buckets < cap - cur_atoms


def can_fold_sqrt_call(
    *,
    math_no_errno: bool,
    callee_name: str,
    arg_type: str,
    ret_type: str,
    calling_conv: str = "C",
    is_musttail: bool = False,
    is_convergent_call: bool = False,
    is_variadic_call: bool = False,
    callee_is_user_declared: bool = True,
    callee_linkage: str = "Import",
    callee_has_body: bool = False,
    callee_is_convergent: bool = False,
    callee_cc: str = "C",
    callee_variadic: bool = False,
    callee_param_types: tuple[str, ...] = ("f64",),
    callee_ret_types: tuple[str, ...] = ("f64",),
    arg_count: int = 1,
    is_scalar_arg: bool = True,
) -> bool:
    """Gate `math_no_errno` `sqrt`/`sqrtf` lowering to bodyless non-convergent C imports (#15539)."""
    if math_no_errno is not True:
        return False
    if is_musttail or is_convergent_call or is_variadic_call:
        return False
    if calling_conv != "C" or arg_count != 1 or not is_scalar_arg:
        return False
    if ret_type == "f64":
        if callee_name != "sqrt":
            return False
    elif ret_type == "f32":
        if callee_name != "sqrtf":
            return False
    else:
        return False
    if arg_type != ret_type:
        return False
    if not callee_is_user_declared or callee_linkage != "Import" or callee_has_body:
        return False
    if callee_is_convergent or callee_cc != "C" or callee_variadic:
        return False
    if tuple(callee_param_types) != (ret_type,) or tuple(callee_ret_types) != (ret_type,):
        return False
    return True


def fold_sqrt_const(value: float, **kwargs: Any) -> float | None:
    """Constant-fold `sqrt`/`sqrtf` only when `#15539` guard passes and input is finite non-negative."""
    if not can_fold_sqrt_call(**kwargs):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        return None
    root = math.sqrt(fval)
    if kwargs.get("ret_type") == "f32":
        return struct.unpack("<f", struct.pack("<f", root))[0]
    return root


def _read_bounded_file(path: Path, max_bytes: int, label: str) -> bytes:
    st = _slsa.refuse_if_symlink_or_reparse(path, label=label, must_exist=True, require_regular=True)
    assert st is not None
    if st.st_size > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes ({st.st_size} bytes)")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or not _slsa._same_file_identity(st, fst):
            raise ValueError(f"{label} identity changed during open (CWE-59)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} bytes during read")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _is_binary_path_or_bytes(path: Path, head: bytes) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    if any(head.startswith(magic) for magic in BINARY_MAGICS):
        return True
    return b"\x00" in head


def _find_symbol_tool() -> tuple[str, str] | None:
    candidates: list[tuple[str, str]] = [
        ("llvm-nm", "llvm-nm"),
        ("nm", "nm"),
        ("dumpbin", "dumpbin"),
    ]
    for kind, exe in candidates:
        found = shutil.which(exe)
        if found:
            return kind, found
    if os.name == "nt":
        for kind, full in (
            ("llvm-nm", r"C:\msys64\mingw64\bin\llvm-nm.exe"),
            ("nm", r"C:\msys64\mingw64\bin\nm.exe"),
        ):
            if Path(full).is_file():
                return kind, full
    return None


def _normalize_symbol_token(raw_sym: str) -> str:
    sym = raw_sym.strip()
    if sym.startswith("__imp_"):
        sym = sym[6:]
    elif sym.startswith("_imp__"):
        sym = sym[6:]
    if "@" in sym:
        sym = sym.split("@", 1)[0]
    if sym.startswith("_") and sym[1:] in FORBIDDEN_NET_SYMBOLS:
        sym = sym[1:]
    return sym


def _extract_symbol_names_from_text(text: str, *, fmt: str = "auto") -> list[str]:
    symbols: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.endswith(":"):
            continue
        if fmt == "posix":
            m_pos = _NM_POSIX_LINE_RE.fullmatch(line)
            if m_pos:
                symbols.append(m_pos.group(1))
                continue
        elif fmt == "bsd":
            m_bsd = _NM_BSD_LINE_RE.fullmatch(line)
            if m_bsd:
                symbols.append(m_bsd.group(1))
                continue
        else:
            m_bsd = _NM_BSD_LINE_RE.fullmatch(line)
            if m_bsd:
                symbols.append(m_bsd.group(1))
                continue
            m_pos = _NM_POSIX_LINE_RE.fullmatch(line)
            if m_pos:
                symbols.append(m_pos.group(1))
                continue
        # Plain one-symbol-per-line or whitespace-delimited dumpbin import line.
        tokens = line.split()
        if len(tokens) == 1:
            symbols.append(tokens[0])
        else:
            symbols.append(tokens[-1])
    return symbols


def _scan_forbidden_net_symbols(symbols: list[str]) -> list[str]:
    hits: list[str] = []
    seen: set[str] = set()
    for sym in symbols:
        norm = _normalize_symbol_token(sym)
        is_hit = (
            norm in FORBIDDEN_NET_SYMBOLS
            or _FORBIDDEN_CRATE_RE.search(sym) is not None
            or _RUST_MANGLED_REQWEST_RE.search(sym) is not None
        )
        if is_hit and sym not in seen:
            seen.add(sym)
            hits.append(sym)
    return hits


def verify_micro_seal(
    target_path: str | Path,
    *,
    max_bytes: int = MAX_MICRO_BINARY_BYTES,
) -> dict[str, Any]:
    """Verify `NXH-W12-01` `nexus-micro` (`<= 3 MiB`) binary size & `.Net`-seal symbol policy."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    path = Path(target_path)
    errors: list[str] = []

    try:
        st = _slsa.refuse_if_symlink_or_reparse(path, label="micro_seal_target", must_exist=True, require_regular=True)
    except (OSError, ValueError) as exc:
        return {
            "ok": False,
            "gate": "NXH-W12-01",
            "path": str(path),
            "is_binary": None,
            "size_bytes": None,
            "max_bytes": max_bytes,
            "size_limit_checked": False,
            "symbol_tool": None,
            "symbol_count": 0,
            "forbidden_symbols": [],
            "errors": [str(exc)],
        }

    assert st is not None
    size_bytes = int(st.st_size)

    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or not _slsa._same_file_identity(st, fst):
                raise ValueError("micro_seal_target identity changed during open (CWE-59)")
            head = os.read(fd, 4096)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        return {
            "ok": False,
            "gate": "NXH-W12-01",
            "path": str(path),
            "is_binary": None,
            "size_bytes": size_bytes,
            "max_bytes": max_bytes,
            "size_limit_checked": False,
            "symbol_tool": None,
            "symbol_count": 0,
            "forbidden_symbols": [],
            "errors": [str(exc)],
        }

    is_binary = _is_binary_path_or_bytes(path, head)
    symbol_tool: str | None = None
    symbol_fmt = "auto"
    symbols_text = ""

    if is_binary:
        if size_bytes > max_bytes:
            errors.append(
                f"nexus-micro binary exceeds {max_bytes} bytes (3 MiB limit): {size_bytes} bytes"
            )
        tool_info = _find_symbol_tool()
        if tool_info is None:
            errors.append("no symbol inspection tool (llvm-nm, nm, or dumpbin) available to verify binary .Net-seal")
        else:
            symbol_tool, tool_path = tool_info
            if symbol_tool == "dumpbin":
                cmd = [tool_path, "/nologo", "/imports", "/symbols", str(path)]
                symbol_fmt = "auto"
            else:
                cmd = [tool_path, "-P", str(path)]
                symbol_fmt = "posix"
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False, check=False)
                if proc.returncode != 0:
                    # Fallback without -P if format requires plain invocation (e.g., PE import/export table).
                    if symbol_tool in ("nm", "llvm-nm"):
                        proc = subprocess.run(
                            [tool_path, str(path)],
                            capture_output=True,
                            text=True,
                            timeout=30,
                            shell=False,
                            check=False,
                        )
                        symbol_fmt = "bsd"
                if proc.returncode != 0:
                    err_msg = (proc.stderr or proc.stdout or "symbol extraction failed").strip()
                    errors.append(f"{symbol_tool} failed (exit {proc.returncode}): {err_msg[:240]}")
                else:
                    symbols_text = proc.stdout
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(f"{symbol_tool} invocation failed: {exc}")
    else:
        try:
            raw_text = _read_bounded_file(path, MAX_SYMBOLS_FILE_BYTES, "symbols_file")
            symbols_text = raw_text.decode("utf-8")
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            errors.append(f"failed to read symbols listing safely: {exc}")

    symbols = _extract_symbol_names_from_text(symbols_text, fmt=symbol_fmt) if symbols_text else []
    forbidden = _scan_forbidden_net_symbols(symbols)
    if forbidden:
        errors.append(f"forbidden network import symbol(s) detected: {', '.join(forbidden)}")

    return {
        "ok": len(errors) == 0,
        "gate": "NXH-W12-01",
        "path": str(path),
        "is_binary": is_binary,
        "size_bytes": size_bytes,
        "max_bytes": max_bytes,
        "size_limit_checked": is_binary,
        "symbol_tool": symbol_tool,
        "symbol_count": len(symbols),
        "forbidden_symbols": forbidden,
        "errors": errors,
    }


def get_audit_summary() -> dict[str, Any]:
    """Return JSON summary of the 43-commit Wave N11 upstream classification & ported guards."""
    counts: dict[str, int] = {"ported": 0, "already-solved": 0, "skipped": 0}
    for entry in UPSTREAM_N11_LEDGER:
        counts[entry["status"]] += 1
    return {
        "ok": True,
        "wave": "N11",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_license": UPSTREAM_LICENSE,
        "base_sha": UPSTREAM_BASE_SHA,
        "head_sha": UPSTREAM_HEAD_SHA,
        "range": UPSTREAM_RANGE,
        "total_commits": len(UPSTREAM_N11_LEDGER),
        "counts": counts,
        "ported_prs": [entry["pr"] for entry in UPSTREAM_N11_LEDGER if entry["status"] == "ported"],
        "micro_seal_gate": {
            "id": "NXH-W12-01",
            "max_binary_bytes": MAX_MICRO_BINARY_BYTES,
            "forbidden_net_symbols_count": len(FORBIDDEN_NET_SYMBOLS),
        },
        "capability_contract": CAPABILITY_CONTRACT,
        "ledger": list(UPSTREAM_N11_LEDGER),
    }
