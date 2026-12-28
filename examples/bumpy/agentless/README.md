# Bumpy without agents: the C from the executable alone

The rest of examples/bumpy works on a decompilation that people and agents wrote. This directory is the other way in, and the reason for this branch: `tools/exe2c.py` (docs/exe2c.md) takes BUMPY.EXE and nothing else of Bumpy's, and gives C for the functions the compiler made, with no model called.

- `exhume.toml`: the configuration. It names the EXE and the toolchain, and no source, target, map, symbol or listing.
- `prove.sh`: runs the steps, writes everything under `build/bumpy-agentless`, and passes only if the program linked again has BUMPY.EXE's image. It leaves out exe2c.py's `control` step.

Requirements: your own `BUMPY.EXE` (`BUMPY_EXE`), the toolchain (`EXHUME_TC`, `EXHUME_TASM`), and two things that are not part of Exhume: the decompiler that works from objects (`EXHUME_DECOMPILER`) and the library of the tc101 port (`TCC101_LIB`), both in [our fork of borland-reborn](https://github.com/alternati/borland-reborn), branch `tc101-decompilation`. docs/exe2c.md says what each must offer.

Run on 27 December 2026: 276 of the EXE's 345 functions match (29,637 of 32,022 bytes; 9 of them doubtful, with a constant that could be an address or a number). Of the other 69 (2,385 bytes), 18 come near and 51 are incomplete. Of the 30 files found, 5 are right whole, and they hold 29,486 bytes of code. The link takes those from their C and copies the other 47,329 of the image's 108,096 bytes from the EXE; the image is then equal to BUMPY.EXE's. The header is laid out as in the shipped EXE; its relocations come in another order, and TLINK's own minimum allocation and relocation table offset differ from the shipped ones, so what `EQUAL` says is about the image. A changed constant, two exchanged variables and a changed initial value, planted one at a time, are each seen.
