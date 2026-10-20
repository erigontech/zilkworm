# The window analyzers, kept out of the scratchpad

These are the scripts the speed loop actually reads its windows with, archived from the agent
scratch directory they grew up in (`../scratchpad/dd151684/`) because the `run-window-iter*.sh`
scripts in `../scripts/` invoke them by that path and a scratch directory is not a home.

- `window.py`, `window2.py` -- the early per-block printers.
- `window3.py` -- the one the window runners call: 320 blocks from a mark, all/clean split by the
  `io_stall` classifier, the `ms.*` columns, reuse, pool and arrival lag.
- `window4.py`, `window5.py` -- the tail and slow-state studies.
- `majflt_per_block.py` -- per-block major faults by thread class, which is where the
  "the tail is one read at a time" finding and the 2.9x `majflt.serial` reading both came from.
- `harness.sh` -- the scratch rig that rebuilt and ran a tagged subset.

The live copies are in `~/Documents/code/ethnode/` (not a repo); these are the record of what
produced each row of `../../../speed-loop.md`. `window-ab.py` and `window-respec.py`, written
later, are in `../../2026-10-20/scripts/`.
