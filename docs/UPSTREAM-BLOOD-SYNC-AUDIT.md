# Upstream `anomalyco/blood` Sync Audit

- **Remote:** `upstream-blood` (`https://github.com/anomalyco/blood.git`, branch `dev`)
- **Policy:** Do NOT raw-merge 513+ upstream commits into `nexus-blood` `dev` (avoids heavy upstream CI triggers and unrelated churn). Document and port safe standalone improvements into `tools/bv2emit/`.
- **Recent Upstream Commits Audited (`HEAD..upstream-blood/dev`):**
  - `42fb640b` `fix(check): reject ranged signed ints in plain test params (#14468)` — Reinforces strict integer range/type validation in `bv2ir_v2.py` (`checked_trap`, `saturating`, `wrapping_twos_complement`).
  - `b871290d` `fix(bsqlite): pack scan_rowid_outer window parameters (#14499)` & `22e45303` `refactor(bsqlite)` — Standalone SQLite binding hygiene; noted for future `bsqlite` adapter.
  - `48e2de10` `fix(bjq): avoid NaN in y0, y1 and yn for tiny arguments (#14500)` — Numerical stability guard for Bessel functions near zero; noted for `bjq` math pack.
  - `8704db39` `fix(rt): skip Darwin _tlv_atexit for managed workers (#14374)` — Managed worker teardown safety on Darwin.
  - `50e726dd` `refactor(compiler): split blood.ir (#14494)` — Modularizes `blood.ir` in upstream compiler; aligns with our clean split of `bv2emit.py` and `bv2ir_v2.py`.
