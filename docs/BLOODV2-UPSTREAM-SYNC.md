# Syncing Upstreams (`upstream-blood` & `upstream-ftlc`)

```bash
# One-time setup after cloning Shatoshinakamoto/nexus-blood (formerly BloodV2):
git remote add upstream-blood https://github.com/anomalyco/blood.git
git remote add upstream-ftlc https://github.com/rysana-os/ftlc.git

# Fetch latest upstream references without disturbing BloodV2 branches:
git fetch upstream-blood dev
git fetch upstream-ftlc master

# Review changes before porting/merging:
git log --oneline HEAD..upstream-blood/dev | head -n 30
git log --oneline upstream-ftlc/master -n 20
```

## Legal Rules When Syncing
- Preserve `LICENSE` (**MIT**, Copyright (c) 2026 Anomaly) and `THIRD-PARTY-NOTICES.md`.
- If any code from `rysana-os/ftlc` is ever adapted, preserve Rysana's **MIT + runtime exception** and the **LLVM libc / Arm Optimized Routines Apache-2.0-with-LLVM-exception** notices verbatim.
- Do **not** use the trademarked **"FTLC"** name or logo as BloodV2 branding.
- Inspect any `blood lint --fix` diffs carefully (`anomalyco/blood#4980`) and re-run `tools/bv2emit/test_bv2emit.py`.
