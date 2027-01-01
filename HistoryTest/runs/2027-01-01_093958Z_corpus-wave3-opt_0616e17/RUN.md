# BloodV2 AFTER: 656-Repo scandir + O(1) Maps + Parallel 20-Target Matrix

- Run ID: `2027-01-01_093958Z_corpus-wave3-opt_0616e17`
- Date (UTC): `2027-01-01T09:39:58.295254+00:00`
- Area: `corpus-wave3-opt`
- Commit: `0616e17` (`dev`)
- Record type: **captured**
- Verdict: **`fail`** (exit `1`, `25.070s`)
- Counts: passed=`17` failed=`0` skipped=`3`

## Summary
os.scandir + O(1) marker maps (25784.7ms -> 3675.7ms = 7.01x faster, 0 parity diffs across 656 repos) + parallel 6-worker 20-target matrix (Wave 2 BEFORE: 46.321s on 482 repos)

## Files
- `command.txt` — exact argv
- `environment.md` — OS, arch, Python, CPU count
- `results/summary.txt` — machine-readable verdict & duration
- `logs/output.log` — scrubbed stdout/stderr
- `manifest.json` — SHA-256 digests & chain link
