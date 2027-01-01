# HistoryTest Audit, Cross-OS Hardening & LLM Shadow-Workspace Workflow

_Audited `2027-01-01` across all **22** append-only SHA-256-chained runs (`BloodV2`: `13`, `nexus-polycc`: `7`, `nexus-router`: `2`), plus GitHub Actions `ubuntu-latest` cloud runs and local `WSL Ubuntu-22.04` (`Linux 6.18.58.1`)._

---

## 1. Historical Failures Audited & Resolved

| Repo / Run | Failure / Finding | Root Cause | Permanent Fix |
|---|---|---|---|
| `BloodV2` `2027-01-01_064938Z_route-c-extra_38adf4e` | `exit 5` (0 tests run) | `unittest -k "A or B"` unsupported boolean expression | Separate `-k` flags (`064946Z`, `7/7` pass) |
| `BloodV2` `2027-01-01_082051Z_corpus-wave1_02ae78b` | `parse_bv2()` TypeError | Draft test used `module=` kwarg not in `bv2parse.py` | Valid `.bv2` syntax + 1-arg call (`082106Z` pass) |
| `BloodV2` `2027-01-01_082722Z_corpus-wave1-full_0cd3fe3` | `ValueError: unsupported comment prefix: ';;'` | `adapter_stamp.py` lacked `;` (LLVM IR), `;;` (WAT), and broke line-1 `#!`/`#version` | Extended `adapter_stamp.py` (`ce58fbd`, `20/20` stamps verified) |
| All 3 repos (`53114937800`, `53114941945`, `53114946743`) | Linux CI `sha256 mismatch` across every file | Windows `write_text()` wrote `\r\n`, hashed `\r\n`, Git normalized to `\n` | Canonical LF writes + `.gitattributes` `HistoryTest/** text eol=lf` + legacy CRLF→LF verify fallback (`cacfd9c`, `768bd58`, `60ffb588`) |
| `BloodV2` Linux run `53115177621` | `pub-pure-bash` failed (`11/12` showcase) | Ubuntu `/bin/sh` (`dash`) rejected bashisms passed by MSYS2 `sh` | Route bash scripts to `bash -n` (`dd6c043` → `53115462813` **`12/12` pass**) |
| `nexus-polycc` `2027-01-01_082732Z_corpus-multi-cpp_36dc015` | `onetrueawk` & `llm.c` failed MinGW `-std=c11` | Real upstream Win32 portability defects (`proto.h:196` `popen`/`dllimport`; `utils.h:92,184` missing `<winsock2.h>` & 2-arg POSIX `mkdir`) | `llm.c` passes on Linux glibc (`37.03 ms`); added `_classify_diag()` so LLMs receive structured root-cause categories |
| All 3 repos `INDEX.csv` | Blank `passed`/`failed`/`skipped` for non-`unittest` runs | `_parse_unittest_counts` only matched Python `unittest` | Upgraded to parse `unittest`, `node --test`, and JSON harness summaries |

---

## 2. Dedicated LLM Conversion Workspace (`shadow_workspace.py`)

Allows developers and LLMs to maintain a **dedicated sidecar `.bv2` conversion folder space** alongside any existing repository, iterate rapidly in BloodV2, audit everything automatically, and export release-ready native files back into the original project layout without disrupting public releases:

```bash
# 1. Initialize dedicated sidecar workspace (zero mutations to source_repo)
python tools/bv2emit/shadow_workspace.py init <source_repo> <source_repo>-bv2 --lang python

# 2. Check source-repo commit drift & hand-edited export drift (R4)
python tools/bv2emit/shadow_workspace.py status <source_repo>-bv2

# 3. Auto-audit every .bv2 module, emit @generated sha256 files & exports/release-diff.patch
python tools/bv2emit/shadow_workspace.py export <source_repo>-bv2

# 4. Explicit opt-in only: apply mapped release files back to original repo layout
python tools/bv2emit/shadow_workspace.py export <source_repo>-bv2 --apply-to-source
```

Security invariants: refuses symlinks/path traversal (`CWE-22`/`CWE-59`), refuses silent overwrite of hand-edited target files (`R4` drift guard), appends structured JSONL traces to `traces/audit.jsonl`, and embeds zero-exec `workspace_setup.py` v3 configs in `config/`.

---

## 3. Built-In Full-Stack Debugger, Stack-Trace Mapper & Auto-Audit (`bv2_debug.py`)

Eliminates ad-hoc LLM test/debug script boilerplate while keeping full compatibility with custom project test scripts:

```bash
# Step-by-step deterministic BV2-IR execution trace + failing predicate counterexample
python tools/bv2emit/bv2_debug.py trace <file.bv2> --args 10,25

# Full auto-audit: boundary sweep, derived negative counterexamples, CWE-190 range checks,
# @generated sha256 stamps, source-mapped native crash traces & live parity checks
python tools/bv2emit/bv2_debug.py audit <file.bv2> --langs python,ts,c
```
