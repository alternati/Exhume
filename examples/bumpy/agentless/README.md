# Bumpy without agents: C and assembler from the executable alone

The rest of examples/bumpy works on a decompilation that people and agents wrote. This directory is the other way in, and the reason for this branch: `tools/exe2c.py` ([docs/exe2c.md](../../../docs/exe2c.md)) takes BUMPY.EXE and nothing else of Bumpy's, and gives C for the functions the compiler made and assembler for everything else that is not its library, with no model called.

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

# 5. the C and the assembler from BUMPY.EXE, and the program linked again from them
export EXHUME_DECOMPILER="$PWD/../borland-reborn/tc101/inverse"
export TCC101_LIB="$PWD/../borland-reborn/tc101/port/build/libtcc101.so"
TCC101_WORKERS=4 BUMPY_EXE=~/game/BUMPY.EXE sh examples/bumpy/agentless/prove.sh

# 6. change something in build/bumpy-agentless/source, and build it
sh build/bumpy-agentless/source/build.sh
```

WinWorld keeps the disk images: [Turbo C++ 1.01](https://winworldpc.com/product/turbo-c/1x) (its 3.5" set) and [Turbo Assembler 2.0](https://winworldpc.com/product/turbo-assembler/20) (its 5.25" 360k set). Unpack each archive with `7z x`. `BUMPY_EXE` names your copy of the game's program, and [it has to be this one](https://github.com/alternati/bumpy-exhumed/blob/main/docs/BUILDING.md#which-bumpyexe): the copy that circulates needs two bytes put back.

`TCC101_WORKERS` is how many processes work at a time; without it, all the processors but one. With four, step 5 took 8 to 10 minutes on a PC that did other work too. Until it ends, only `build/bumpy-agentless/proof/exe2c.txt` shows how far it is: `tail -f` it in another terminal. Among the lines that it prints at the end must be `link: EQUAL`. Steps 2 to 4 take a minute or two, and the downloads.

What comes out:

- `build/bumpy-agentless/source`: the sources, to read, to change and to build. `README.txt` there says what is what; [docs/exe2c.md](../../../docs/exe2c.md#5-change-it-and-build-it) says how to change them. `source/build/BUMPY.EXE` is the program that they give: as they are, yours, byte for byte. Copy a changed one to where the game's other files are, and start it in DOSBox.
- `build/bumpy-agentless/exe2c`: the analysis. `report.md` says which functions match.

## What it needs

Your own `BUMPY.EXE` (`BUMPY_EXE`; [which one](https://github.com/alternati/bumpy-exhumed/blob/main/docs/BUILDING.md#which-bumpyexe)), the toolchain (`EXHUME_TC`, `EXHUME_TASM`), and two things that are not part of Exhume: the decompiler that works from objects (`EXHUME_DECOMPILER`) and the library of the tc101 port (`TCC101_LIB`), both in [our fork of borland-reborn](https://github.com/alternati/borland-reborn), branch `tc101-decompilation`: `EXHUME_DECOMPILER` is its directory `tc101/inverse`, and `TCC101_LIB` the file `tc101/port/build/libtcc101.so`, which `make shlib` builds in `tc101/port`. [docs/exe2c-notes.md](../../../docs/exe2c-notes.md) says what each must offer.

Run on 30 December 2026: 276 of the EXE's 345 functions match (29,637 of 32,022 bytes; 9 of them doubtful, with a constant that could be an address or a number). Of the other 69 (2,385 bytes), 56 are shown to be hand-written (2,179 bytes) and are no failure of the C, and 13 (206 bytes) come near. Of the 28 files found, 5 are right whole, and they hold 29,486 bytes of code. The link takes those from their C (40,584 bytes with their data), and 23 small functions (151 bytes) that are right in other files. The other 47,178 of the image's 108,096 bytes that are not the compiler's library come from TASM source that the route writes, and none is copied from the EXE; the image is then equal to BUMPY.EXE's.

| in the assembler | bytes |
|---|---|
| instructions, where something shows that the processor comes | 9,341 |
| instructions that are likely: a pointer or a table names them, and they read as code to every end | 17,543 |
| instructions that nothing seen reaches: they read as whole routines from the first byte to the last | 1,142 |
| data directives, each with its reason beside it | 19,152 |

Of the data, 15,768 bytes are the variables of the files, and 2,376 have `nothing shows what this is` for a reason. The routines that nothing seen reaches are no proof either: 6 of the 65 stretches between what is known read so, and asked 7,328 times of the program's own data, as a control, that was so 15 times, wrongly. An equal image does not prove which bytes are code, since they are the same both ways; docs/exe2c-notes.md ("The assembler of the rest") says what each kind rests on.

The header is laid out as in the shipped EXE; its relocations come in another order, and TLINK's own minimum allocation and relocation table offset differ from the shipped ones, so what `EQUAL` says is about the image. A changed constant, two exchanged variables and a changed initial value, planted one at a time in the C, are each seen, and so are a changed instruction and a changed datum in the assembler: each in its byte and in no other.
