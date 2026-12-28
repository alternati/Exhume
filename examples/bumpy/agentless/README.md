# Bumpy without agents: the C from the executable alone

The rest of examples/bumpy works on a decompilation that people and agents wrote. This directory is the other way in, and the reason for this branch: `tools/exe2c.py` (docs/exe2c.md) takes BUMPY.EXE and nothing else of Bumpy's, and gives C for the functions the compiler made, with no model called.

- `exhume.toml`: the configuration. It names the EXE and the toolchain, and no source, target, map, symbol or listing.
- `prove.sh`: runs the steps, writes everything under `build/bumpy-agentless`, and passes only if the program linked again has BUMPY.EXE's image. It leaves out exe2c.py's `control` step.

## Every step, in order

On Ubuntu 24.04, also under WSL, from a folder of your choice. The two programs of Borland's and the game are yours to supply.

```sh
# 1. the packages
sudo apt install git make gcc curl python3-venv nodejs mtools p7zip-full

# 2. this branch of Exhume, its Python packages, and the DOS that runs Borland's tools
git clone -b agentless-decompilation https://github.com/alternati/Exhume.git
cd Exhume
python3 -m venv .venv && .venv/bin/pip install -r tools/requirements.txt
sh tools/setup-emu2.sh

# 3. the compiler and the assembler, from your disk images (below): DIR is where you unpacked them
sh profiles/borland-tc101/setup-tc.sh   "DIR/Borland Turbo C++ 1.01 (3.5)"
sh profiles/borland-tc101/setup-tasm.sh "DIR/Borland Turbo Assembler 2.0 (5.25-360k)"

# 4. the decompiler, and the compiler's library it works with
git clone -b tc101-decompilation https://github.com/alternati/borland-reborn.git ../borland-reborn
make -C ../borland-reborn/tc101/port lib shlib

# 5. the C from BUMPY.EXE, and the program linked again from it
export EXHUME_DECOMPILER="$PWD/../borland-reborn/tc101/inverse"
export TCC101_LIB="$PWD/../borland-reborn/tc101/port/build/libtcc101.so"
BUMPY_EXE=~/game/BUMPY.EXE sh examples/bumpy/agentless/prove.sh
```

WinWorld keeps the disk images: [Turbo C++ 1.01](https://winworldpc.com/product/turbo-c/1x) (its 3.5" set) and [Turbo Assembler 2.0](https://winworldpc.com/product/turbo-assembler/20) (its 5.25" 360k set). Unpack each archive with `7z x`. `BUMPY_EXE` names your copy of the game's program, and [it has to be this one](https://github.com/alternati/bumpy-exhumed/blob/main/docs/BUILDING.md#which-bumpyexe): the copy that circulates needs two bytes put back.

Step 5 takes about five minutes on a PC with 12 cores and prints nothing until it ends; steps 2 to 4, a minute or two and the downloads. Its last lines must be `link: EQUAL` and the place of the report. The C is in `build/bumpy-agentless/exe2c`: `src/` has each function, `files/` each whole file, and `report.md` says which match.

## What it needs

Your own `BUMPY.EXE` (`BUMPY_EXE`; [which one](https://github.com/alternati/bumpy-exhumed/blob/main/docs/BUILDING.md#which-bumpyexe)), the toolchain (`EXHUME_TC`, `EXHUME_TASM`), and two things that are not part of Exhume: the decompiler that works from objects (`EXHUME_DECOMPILER`) and the library of the tc101 port (`TCC101_LIB`), both in [our fork of borland-reborn](https://github.com/alternati/borland-reborn), branch `tc101-decompilation`: `EXHUME_DECOMPILER` is its directory `tc101/inverse`, and `TCC101_LIB` the file `tc101/port/build/libtcc101.so`, which `make shlib` builds in `tc101/port`. docs/exe2c.md says what each must offer.

Run on 27 December 2026: 276 of the EXE's 345 functions match (29,637 of 32,022 bytes; 9 of them doubtful, with a constant that could be an address or a number). Of the other 69 (2,385 bytes), 18 come near and 51 are incomplete. Of the 30 files found, 5 are right whole, and they hold 29,486 bytes of code. The link takes those from their C and copies the other 47,329 of the image's 108,096 bytes from the EXE; the image is then equal to BUMPY.EXE's. The header is laid out as in the shipped EXE; its relocations come in another order, and TLINK's own minimum allocation and relocation table offset differ from the shipped ones, so what `EQUAL` says is about the image. A changed constant, two exchanged variables and a changed initial value, planted one at a time, are each seen.
