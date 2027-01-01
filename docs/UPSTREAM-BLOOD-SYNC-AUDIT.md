# Upstream `anomalyco/blood` Sync Audit

- **Remote:** `upstream-blood` (`https://github.com/anomalyco/blood.git`, branch `dev`)
- **Vendored Snapshot:** `third_party/upstream/blood` (imported from upstream commit `801c30407b633d25ec810bbca7a9f49f02a98974`) vs `projects/bloodv2` (forked from `73e071c0742e925505cc4bf7d376256c3cf617f2` + BloodV2 overlay).
- **Policy:** Do NOT raw-merge upstream commits into `nexus-blood` `dev` (avoids heavy upstream CI triggers and unrelated churn). Document and port safe standalone improvements into `tools/bv2emit/`.

## Read-Only Tree Delta Summary (`2027-01-01`)

- **File counts:** `third_party/upstream/blood` = `9,295` files; `projects/bloodv2` = `8,474` files (`1,018` upstream-only, `197` BloodV2-only).
- **Key shared directory hash comparison:**
  - `compiler/own`: `same=116`, `modified=38`, `only_upstream=3` (`flow_folds_fast_tests.blood`, `linear_field_diag_tests.blood`, `rebind_slot_loan_tests.blood`).
  - `compiler/check`: `same=181`, `modified=92`, `only_upstream=3` (`catch_recovered_tests.blood`, `foreign_cfn_call_tests.blood`, `for_mut_inline_alias_tests.blood`).
  - `compiler/ir`: `same=29`, `modified=11`, `only_upstream=0`.
  - `std/crypto`: `same=46`, `modified=0`, `only_upstream=0`.
  - `pkg/crypto`: `same=21`, `modified=0`, `only_upstream=0` (`pkg/crypto/awslc` present alongside pure-Blood `aes_gcm`, `argon2`, `ed25519`, `hmac`, `p256`, `p384`, `pbkdf2`, `rsa`).
  - `pkg/tls`: `same=74`, `modified=2`, `only_upstream=0` (`std/tls` does not exist in either tree).
  - `.github/workflows`: `same=6`, `modified=15`, `only_upstream=2` (`ci-macos.yml`, `schedule-gate.yml`).
- **Major upstream-only subsystems (skip raw merge; evaluate selectively):**
  - Native backend & linker rewrite: `backend/opt` (`207`), `backend/x64` (`71`), `backend/arm64` (`61`), `backend/codegen` (`51`), `backend/ir` (`32`), `backend/ll` (`31`), `backend/driver` (`12`), `backend/fuzz` (`11`), `backend/obj` (`9`), `backend/interp` (`6`), `linker/driver` (`29`), `linker/macho` (`27`), `linker/elf` (`20`), `linker/incr` (`15`), `linker/core` (`15`), `linker/wasm` (`6`), `linker/ar` (`5`).
  - Tooling & packages: `tools/bbtool` (`48`), `tools/ldoracle` (`25`), `tools/bld` (`19`), `tools/bb` (`11`), `pkg/ui` (`35` upstream-only vs `8` BloodV2-only), `pkg/jsonschema` (`18`), `pkg/xz` (`12`), `pkg/s3` (`10`), `pkg/humanize` (`6`), `pkg/sql` (`5`), `pkg/bitmap` (`5`).
  - Compiler front-end & bench: `compiler/query` (`29`), `compiler/drive` (`13`), `compiler/llvm` (`9`), `compiler/lint` (`8`), `bench/backend` (`29`), `apps/bdev` (`18`), `releases/migrations` (`9`: `to-0.0.24..to-2027.1.1.blood`).

## Port / Skip Decisions

| Upstream Delta | Decision | Rationale / BloodV2 Target |
|---|---|---|
| `compiler/own/rebind_slot_loan_tests.blood` & `compiler/check/for_mut_inline_alias_tests.blood` | **Port concept** | Standalone alias/rebind/escape verifier implemented in `tools/bv2emit/ownership_alias_gate.py` (`BV2-ENT-01`). |
| `pkg/crypto/awslc` vs pure-Blood `std/crypto` & `pkg/crypto/*` | **Gate (no raw merge)** | Unchanged between snapshots; production gate enforces `crypto.awslc` or external TLS termination in `tools/bv2emit/ownership_alias_gate.py` (`BV2-ENT-02`). |
| `backend/fuzz/*` (`11` files) | **Complement** | Seeded deterministic `bv2parse`/`bv2emit` mutation fuzzer in `tools/bv2emit/sbom_and_fuzz_gate.py` (`BV2-ENT-14` smoke; continuous 10M-exec CI still pending). |
| `backend/{opt,x64,arm64,codegen,ir,ll}` & `linker/*` | **Skip (defer)** | Large native-backend churn outside `tools/bv2emit/` scope; keep isolated until upstream stabilizes and benchmarks justify merge. |
| `.github/workflows/{ci-macos.yml,schedule-gate.yml}` | **Skip for now** | Would trigger extra CI minutes; evaluate in batched CI PR. |
| `releases/migrations/to-2027.1.1.blood` & `pkg/ui` (`35` files) | **Defer** | Review during next Blood compiler bootstrap / `BV2-ENT-04` offscreen `wgpu` work. |

## Recent Upstream Commits Audited (`HEAD..upstream-blood/dev`)

- `42fb640b` `fix(check): reject ranged signed ints in plain test params (#14468)` — Reinforces strict integer range/type validation in `bv2ir_v2.py` (`checked_trap`, `saturating`, `wrapping_twos_complement`).
- `b871290d` `fix(bsqlite): pack scan_rowid_outer window parameters (#14499)` & `22e45303` `refactor(bsqlite)` — Standalone SQLite binding hygiene; noted for future `bsqlite` adapter.
- `48e2de10` `fix(bjq): avoid NaN in y0, y1 and yn for tiny arguments (#14500)` — Numerical stability guard for Bessel functions near zero; noted for `bjq` math pack.
- `8704db39` `fix(rt): skip Darwin _tlv_atexit for managed workers (#14374)` — Managed worker teardown safety on Darwin.
- `50e726dd` `refactor(compiler): split blood.ir (#14494)` — Modularizes `blood.ir` in upstream compiler; aligns with our clean split of `bv2emit.py` and `bv2ir_v2.py`.
