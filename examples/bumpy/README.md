# Example: Bumpy's Arcade Fantasy

This is the configuration and the proof of a decompilation that is already done, not a way to start one: for a new game, make a project of its own (docs/method.md). It goes with the Bumpy project, [Bumpy Exhumed](https://github.com/alternati/bumpy-exhumed), as examples/uw2 goes with Underworld Exhumed: `prove.sh` needs a checkout of it.

BUMPY.EXE (Loriciel, DOS, 1992; Turbo C++ 1.01, compact model, no overlays) is this fork's case study. The decompilation itself, the Bumpy project (`bumpy/` in that repository), is not here: neither its C nor its target tables, and nor is anything of the game. This directory holds what Exhume needs to work on it, in the shape of examples/uw2, so that the two can be read side by side.

- `exhume.toml`: Bumpy's configuration. Every Bumpy-specific constant the generic tools need is here: the EXE, DGROUP's paragraph, the IDA listing, the toolchain directories, the gate, the port and its replay sessions. By default it works in place on `bumpy/` in a Bumpy Exhumed checkout at `~/bumpy-exhumed` (`BUMPYDECOMP` names another); `EXHUME_BUILD`, `EXHUME_SYMBOLS`, `EXHUME_MATCHED` and `EXHUME_MAP` send outputs elsewhere.
- `link.py`: the link stage, a reference implementation, the Bumpy project's own with its paths taken from exhume.toml. It is much smaller than UW2's, since there are no overlays: the units in the order of `map/units.tsv`, the stock C0C.OBJ and CC.LIB, TLINK in headless DOS, the header laid out again as in the shipped EXE, and exediff. `--mod` is the modding build (docs/link.md).
- `port/`: the native port's fuzz targets (port/README.md).
- `prove.sh`: runs Exhume's tools on the Bumpy project without writing to it: every source built, two fresh matches (a C file and an assembly module), verify on every source, symbols.tsv rebuilt from scratch and compared with the project's, the exact link compared with BUMPY.EXE, addrscan, and the modding build with nothing changed (equal to the exact link). With `--fuzz`, the port's C against the original's routines too.

Requirements beyond Exhume's: the Bumpy project, your own `BUMPY.EXE` (`BUMPY_EXE`, default `~/game/BUMPY.EXE`; the sha1 is in exhume.toml), its IDA listing (`BUMPY_ASM`), and the Turbo C++ 1.01 and TASM 2.0 directories (`EXHUME_TC`, `EXHUME_TASM`, default those of a checkout at `~/Exhume`).

Run on 27 December 2026: 40 of 40 sources built and verified, symbols.tsv equal to the project's, the link byte-identical to BUMPY.EXE, and the modding build equal to it. With one number changed in a copy of one C file, the script fails, at verify, at symbols.tsv and at both links. With `--fuzz`, 365 routines and 72,840 cases, none different (seed 501842929; about 17 minutes with 4 processes on a busy machine).
