# From an old DOS program to sources that you can change

You have a DOS program and not its sources. It was made with Turbo C++ 1.01. `tools/exe2c.py` reads the EXE and writes a directory with:

- C, for what the compiler made;
- assembler, for the rest (code written by hand, and the few functions for which no right C was found);
- one command that builds the program again.

As it comes, the directory builds the same program, byte for byte. You can then change it, build it and run it. No AI is called, and nothing is sent anywhere.

It does not give back what the compiler threw away: names, comments, macros and the original file names. A function is called `sub_1234` and a variable `g_1234`.

This page is for whoever uses it. How it works inside is in [exe2c-notes.md](exe2c-notes.md).

## 1. Is it for your program?

- **The compiler.** Turbo C++ 1.01 puts this text into every program: `Turbo C++ - Copyright 1990 Borland Intl.` Look for it with `strings PROG.EXE | grep Borland`. A program of another compiler, or of another version, is not for this.
- **The model.** Small, medium, compact, large and huge, also with overlays. Not tiny. You do not have to know which it is.
- **Packed programs.** If the text is not there, the EXE may be packed (LZEXE, PKLITE, EXEPACK, DIET). Unpack it first with a tool that writes the EXE back. `exe2c.py` recognises these four and says so.

If the program is not for this, `exe2c.py` says why and stops.

## 2. Install

On Ubuntu 24.04, also under WSL, from a directory of your choice.

```sh
# 1. the packages
sudo apt install git make gcc curl python3-venv nodejs mtools p7zip-full

# 2. Exhume, its Python packages, and the DOS that runs Borland's tools
git clone -b agentless-decompilation https://github.com/alternati/Exhume.git
cd Exhume
python3 -m venv .venv && .venv/bin/pip install -r tools/requirements.txt
sh tools/setup-emu2.sh

# 3. the compiler and the assembler, from your disk images: DIR is where you unpacked them
sh profiles/borland-tc101/setup-tc.sh   "DIR/Borland Turbo C++ 1.01 (3.5)"
sh profiles/borland-tc101/setup-tasm.sh "DIR/Borland Turbo Assembler 2.0 (5.25-360k)"

# 4. the decompiler, borland-reborn, beside Exhume
git clone -b tc101-decompilation https://github.com/alternati/borland-reborn.git ../borland-reborn
make -C ../borland-reborn/tc101/port lib shlib
```

Borland's two programs are yours to supply. WinWorld keeps the disk images: [Turbo C++ 1.01](https://winworldpc.com/product/turbo-c/1x) (the 3.5" set) and [Turbo Assembler 2.0](https://winworldpc.com/product/turbo-assembler/20) (the 5.25" 360k set). Unpack each archive with `7z x`.

The Node.js of the package is enough. You need no `npm`, no IDA and no DOSBox for this.

## 3. Get the sources

Every command on this page is typed in the directory `Exhume`. Make a directory for your program, beside it, with the EXE and a small file, `exhume.toml`:

```sh
mkdir ../myprog
cp /where/it/is/PROG.EXE ../myprog/
cat > ../myprog/exhume.toml <<'END'
[project]
name = "myprog"

[binary]
exe = "PROG.EXE"

[toolchain]
profile = "borland-tc101"
home = "${EXHUME}/toolchain/borland-tc101/TC"
stage = ["${EXHUME}/toolchain/borland-tc101/TC", "${EXHUME}/toolchain/borland-tc101/TASM/TASM.EXE"]

[exe2c]
decompiler = "${EXHUME}/../borland-reborn/tc101/inverse"
END
```

Only `PROG.EXE` and the name are yours to change. `${EXHUME}` is written as it is: the tools know where they are. Then:

```sh
TCC101_WORKERS=4 .venv/bin/python tools/exe2c.py --config ../myprog/exhume.toml
```

- **`TCC101_WORKERS`** is how many processes work at a time. Without it, all the processors but one.
- **How long.** gzip, an EXE of 63 KB, took 4 minutes with `TCC101_WORKERS=4`; a game of 110 KB with 345 functions, 8 to 10 minutes on a PC that did other work too.
- **How far it is.** The steps are `objects`, `switches`, `decompile`, `judge`, `files`, `assembler`, `link`, `source`, `control` and `report`. Each begins its lines with its name. In a long one there is a line every half minute, with how many functions are done.
- **Stop it whenever you want**, with Ctrl-C. The same command goes on from what is done.

A run ends with where the sources are, how to build them and where their program is. The two lines that matter most are these:

```
link: EQUAL to the EXE, with 0 of its 59322 bytes copied: ...
source: ../myprog/source: 13 files in C, 0 in C and assembler, 1 pieces in assembler. It was built once, and is the original, byte for byte
```

`EQUAL` says that the sources give your program again. `0 bytes copied` says that all of it comes from sources and from the compiler's library. If a step fails, it says so, and the command ends with an error.

The first line can also say `NOT equal`, and how much differs. That is not an error of the command: you get the directory all the same, and it builds what was linked. That program is **not** your program, and it can behave differently, also where only a few bytes differ. The line `source:`, `README.txt` and `build.sh` say so each time, and what differs. A byte that somebody changed in the compiler's library is such a case: no source gives it.

## 4. What comes out

`../myprog/source` is for you:

| | |
|---|---|
| `README.txt` | what each file is, for this program |
| `M1234.C` | C. If there is no `M1234.ASM` beside it, the whole file is C |
| `M1234.ASM` | assembler. If there is a `M1234.C` too, some functions of the file are in C and the others here, with the file's variables |
| `G1234.ASM`, `SEGMENTS.ASM` | code that no C file had, and segments of their own |
| `other/F1234.C` | C of a function that is in the assembler, mostly where the compiler makes something a little different of it |
| `parts.toml` | the list of the files, in the order of the link, with the compiler's switches for each |
| `build.sh` | builds the program |
| `original/` | what the build compares with. Leave it as it is |

`../myprog/build/exe2c` is the analysis. Read `report.md` there: how many functions match, which do not, and why. Do not change files in that directory. If you do, `exe2c.py` sees it and stops, since its next run would write over them.

## 5. Change it and build it

```sh
sh ../myprog/source/build.sh
```

It compiles what you changed, links the program, and says where it is. With nothing changed:

```
build: ../myprog/source/build/PROG.EXE is the original PROG.EXE, byte for byte
```

Now open one of the `.C` files, change a text or a number, and give the same command:

```
build: ../myprog/source/build/PROG.EXE, 62982 bytes: not the original PROG.EXE (62906 bytes), as it should be, since these are changed: M3965.C
```

A mistake is shown with its file and line, and then there is no program:

```
M3965.C:462: error: Return statement missing ; in function main
build: FAILED: there is no EXE
```

That is so whatever stops the build: the program of the build before is taken away first.

Run it. A program that only writes text runs here:

```sh
(cd ../myprog/source/build && ../../../Exhume/tools/emu2/emu2 PROG.EXE)
```

One that needs a screen, a mouse or sound runs in DOSBox: copy the new EXE to where the program has its other files.

**What you can do**

- **Make things longer.** Functions, texts, arrays and variables can grow. Everything is linked again.
- **Add functions and variables** to any `.C`. For a new file, write `NEW.C` and add it to `parts.toml`:

      [[part]]
      name = "NEW"
      c = "NEW.C"
      switches = "-ml"

  The first switch is the memory model. It has to be the one that the other parts have.
- **Change a function that is in the assembler.** Change it there; or write a function of the same name into the `.C` beside it, and the C is taken. If it has C in `other/`, `parts.toml` has a line that says how to use it.
- **Change a name** in all the files where it is.

**What to look out for**

- A variable that several files use is declared in each, with `extern`. Change its type or its size in all of them.
- If you make an array longer, its old length can be a number in the code that uses it.
- An address that is in the sources as a plain number does not move when the program grows. `README.txt` names the functions with a value that could be one.
- In the small and medium models code, data and stack have the limits that they always had: 64 KB for the data and the stack together. The linker says when it is too much.

`build.sh --warnings` shows the compiler's warnings too, and `build.sh --again` compiles everything again.

**Your work is not written over.** If you changed something in `source`, a new run of `exe2c.py` leaves that directory alone and says so. To get the sources of the new run too, give another place: `--source DIR`. The directory can be moved, and put into git without `build/`. It needs Exhume, the compiler and the assembler where they were; the first lines of `build.sh` say where that is.

## 6. What to trust

- **"Byte for byte"** is about the whole EXE, and it is checked each time. It proves that the sources give that program. It does not prove that they are what the author wrote.
- **A function that matches** has C that the original compiler turns into the same bytes. In 21 programs that we tried, 1,847 of 1,889 functions match. Those programs were all C, built for this from open sources (gzip, zlib's example, byacc and small ones), in the five models. In a real game with much assembler, 276 of 345 functions match, and 56 of the others were never C.
- **A number that is really an address** does not show while nothing moves. The search finds most of them, and `report.md` counts as doubtful the functions where something could be either.
- **Assembler** is right in its bytes too. What is code there and what is data is a judgement. Each piece of data has the reason beside it.
- **The types are guesses** that give the same code. A structure may have fewer members than it had, and a `/* type unknown */` says that nothing in the program shows what a variable is.
- **The controls.** After the link, `exe2c.py` puts a fault into the sources, links again and wants to see the difference. `report.md` has the results. If a fault is not seen, or something else is seen than the fault, the command fails, and says which of the two it was.

## 7. What it does not do

- Programs of other compilers, or of other versions of this one.
- Good names. You give them as you come to understand the program.
- C that reads like the original's. Macros are written out, letters can be numbers (`case 97:`), and some functions have a `goto`.
- C for code that was written in assembler.
- Every function. For some no right C is found; they stay in assembler, with the C that came nearest in `other/`.
- Tell you that a changed program is right. That is for you to try.

**What was tried.** All 21 of those programs, and the game, came back as the same file, with nothing copied. Then functions, texts and arrays were made longer and new ones were added, in eight of the programs, at least one of each model. The changed programs ran in emu2, showed the change, and gave the same results as the originals in the rest of what was run. The changed game was compared byte by byte with the original; it was not played. Later the step `source` was run on more: 73 programs built from open C sources, and 12 with parts written in assembler by hand. All 85 directories built to the original.

## If something goes wrong

| what it says | what to do |
|---|---|
| `there is no .../exhume.toml` | the path after `--config` is wrong, or the file is not there yet |
| `No module named 'iced_x86'` | use `.venv/bin/python`, as above, and not `python3` |
| `no TASM.EXE` | step 3 of the installation: what is not C is then copied and not written as assembler |
| `INCOMPLETE` for a function | the search passed its limit of time (10 minutes a function). The rest is not touched. `--limit 1800` gives it longer |
| `changed by hand since the steps wrote them` | you changed a file in `build/exe2c`. Copy it to a place of yours, and work in `source`. `--discard` goes on without your change |
| `source: ... is yours, and is left as it is` | nothing is wrong: see "Your work is not written over" |
| `link: NOT equal to the EXE` | see section 3. The names behind it are the files with bytes that differ. When one piece has another length than in your program, all that lies behind it differs too |
| `nothing says whether it is the one changed` | a control of the link was seen, and the linker's map does not say where the place is, as when `link_opts` in `exhume.toml` leaves out `/s`. The control saw one byte differ, and that is all that is known |
| `source: M1234 is in assembler alone, with its C to read in other/` | the directory did not build with the C of that file; the line ends with why. The program is right all the same, and the other files are as they would be |
| `source: M1234 is given as its object, with its source to read in other/` | the same, and its assembler did not build either, or gives another program than the one that was linked. You can change all but that file |

`exe2c.py --help` has all the options and steps. [examples/bumpy/agentless](../examples/bumpy/agentless/README.md) is a whole example, with a game.
