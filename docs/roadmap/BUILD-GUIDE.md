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

## Open goals

| Order | Row | Steps | Check |
|---|---|---|---|
| 1 | `BV2-ENT-03` Windows as a first-class system | clean bootstrap on a fresh Windows 10 and 11, fix what fails, add the CI runner | CI green on Windows twice in a row |
| 2 | translator targets that lack a host compiler (`zig`, `ghc`, `ocamlc`, `elixirc`, `verilator`, `iverilog`, `ghdl`, `gfortran`, `cobc`, `naga` or `tint`, Godot, Unreal) | install one pinned toolchain per target in CI and run the round-trip | the output compiles and gives the same result |
| 3 | missing language versions (C++ 11, 14, 26; Fortran 66, 77, 2003, 2023; others named in the catalog) | one version at a time, with a fixture that uses what is special in it | as above |
| 4 | `BV2-ENT-04` screen tests without a screen | offscreen software drawing backend for the `ui` package on Windows, Linux and macOS | a UI test runs with no window and takes a picture |
| 5 | `BV2-ENT-06` accessibility drivers | headless Linux, then Windows, then macOS | the driver presses a named control without taking the foreground |

Interface work here is the test harness of rows 4 and 5; there is no new screen to design. Software drawing only: do not
use the graphics card without the owner's yes. Anything that runs foreign code (the sandbox track in section 5 of the plan)
is deferred until the owner asks.
