# Blood: how to build the open goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). Source:
[BLOODV2-MASTER-PLAN.md](../BLOODV2-MASTER-PLAN.md). This page contains no checkboxes.
Shared folder rules: `docs/WORKING-GUIDE.md` at the top of the monolithic repository (`projects/bloodv2` there).

Read [AGENTS.md](../../AGENTS.md) first. It wins over this page. In particular: new compiler and tooling code is written
in Blood and Python is not allowed, while parts of the translator under `tools/bv2emit/` are Python. Ask the owner which rule
holds before you add Python there.

## How completion is checked

The acceptance text is met, a test fails without the change, the run is archived in `HistoryTest/`, the plan row names it,
and Claude's audit confirms it. A translator target counts only when its host compiler accepted the output and the program
gave the same result; "emitted" alone does not count. Before a pull request, as `AGENTS.md` says:

```bash
blood test
blood check <changed folders> && blood lint <changed folders>
blood-dev ci ratchet-diff --base <ref> --ratchet lint --scope std --scope compiler --include-advice
BASE_REF=<ref> blood-dev kaizen --strict
```

## Open goals, in order

Checked against `.github/workflows/windows.yml` and `pkg/ui/` on 2027-01-02. Several rows in the plan read "done" while
their status text says a live run is still pending; those are claims until an audit.

### 1. `BV2-ENT-03` Windows as a first-class system

`windows.yml` already builds and tests on `windows-2025` runners and can do a cold bootstrap; Windows is still marked
experimental.
1. Run the workflow by hand with `cold_bootstrap`, `run_clean_room` and `run_nightly`; list every failure.
2. Fix them one at a time, each with its test.
3. Run a clean bootstrap on a real Windows 10 and a Windows 11 computer following `docs/windows-bootstrap.md`, and fix the
   page where it is wrong.
4. Only then remove "experimental" from the docs.

Check: the workflow green twice in a row, and both computers' logs archived.

### 2. `BV2-ENT-04` screen tests without a window

Partly there: on Linux a built program takes `--headless-render out.png --frames 2` (needs `wgpu-native`), and
`pkg/ui/win_shell_tests.blood` draws to a headless surface with the Windows software adapter (`prefer_warp`). macOS smoke
draws through real Metal.
1. Write down which of the three can render without a display and without the graphics card.
2. Linux: force a software Vulkan adapter (lavapipe) in CI and compare the picture with a stored one, with a small
   tolerance.
3. Windows: expose the same picture output through the test command, using the software adapter only.
4. macOS has no software Metal; record that and leave it for the owner's decision.

Check: the CI run makes a picture with no window; a deliberately moved element fails the comparison.

### 3. `BV2-ENT-06` accessibility drivers

`tools/bv2emit/gui_harness.py` already defines the driver contract (`GuiDriver`) and stops a run that changes the
foreground window. Python work here needs the owner's answer first (see above).
1. Linux: a headless compositor or `Xvfb` with AT-SPI: list controls, press one by name.
2. Windows: UI Automation `Invoke`, on a separate desktop so the person's screen is never touched.
3. macOS: a second user session; record what it needs.

Check: a named control is pressed, the foreground does not change, and nothing stays running afterwards.

### 4. Host compilers for the translator targets

For `zig`, `ghc`, `ocamlc`, `elixirc`, `verilator`, `iverilog`, `ghdl`, `gfortran`, `cobc`, `naga` or `tint`, Godot and
Unreal: pin one version with its hash, add a CI job, compile the emitted file and run it. One target per commit. A missing
tool fails the job. Check: same result as the original program.

### 5. Missing language versions

C++ 11, 14 and 26, Fortran 66, 77, 2003 and 2023, and the others named in the catalog: one version at a time, with a
fixture that uses what is special in it. Check as in step 4.

### 6. Pending live runs behind "done" rows

| Row | Missing run |
|---|---|
| `BV2-ENT-05` | a real browser session through `cdp_headless_adapter.py` (`live_cdp_verified` is false) |
| `BV2-ENT-07` | the sandbox itself on Linux and Windows. Deferred with the sandbox track until the owner asks |
| `BV2-ENT-14` | 10 million coverage-guided fuzz runs |
| `BV2-ENT-16` | signed provenance; needs the owner's yes |
| `BV2-ENT-02` | an outside security review of the crypto and TLS code |

Software drawing only: do not use the graphics card without the owner's yes.
