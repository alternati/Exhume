# C from a stripped EXE: notes for who works on the stage

How `tools/exe2c.py` finds what it finds, what each file of its output has, how a change of it is tested, and its limits in detail. To use it on a program, read [exe2c.md](exe2c.md).

`tools/exe2c.py` takes a program whose object files are lost and gives C for each function the compiler made. Three things happen, and only the middle one is not Exhume's:

1. `tools/exeobj.py` rebuilds, from the EXE, the objects it was linked from: one OBJ for each file it finds, with functions, data, fixups and names.
2. An external decompiler, which works from objects, turns each function into C that it has compiled and compared.
3. `match.py` and `verify.py` judge that C against the EXE. The decompiler's own "exact" only makes a candidate.

Then the same for whole files: the decompiler writes each file, `tools/wholefile.py` judges it against the EXE, `tools/objasm.py` writes everything else as assembler, and `tools/relink.py` links the program again from both.

No model is called, and the same inputs give the same C, the same tables and the same EXE. The compiled objects differ in a date: Turbo C++ writes in each one when its source and headers were last changed, TASM when its source was, and the stage has just written them.

    python3 tools/exe2c.py --config exhume.toml                   every step
    python3 tools/exe2c.py --config exhume.toml decompile judge   some of them
    python3 tools/exe2c.py --config exhume.toml --no-listing      without IDA's listing
    python3 tools/exe2c.py --config exhume.toml --limit 120       no function may take more than 120 seconds

## To begin with a program

1. **Is it Turbo C++ 1.01's?** `strings` or a hex editor shows `Turbo C++ - Copyright 1990 Borland Intl.` in its data. A program of another compiler, or a tiny one (`-mt`), is not for this.
2. **Is it packed?** Then that text is not to be seen, and the program has to be unpacked first, by a tool that writes the EXE back (LZEXE, PKLITE, EXEPACK and DIET have such tools). The stage knows these four and says so; any other shows as an EXE that does not begin with the start-up code. An unpacked EXE is a good input, but its header and its table of relocations are the unpacker's, so the link can be equal only with its header laid out again, and less is known ("An EXE that was unpacked", below).
3. **What has to be there.** Turbo C++ 1.01, a directory with `TCC.EXE`, `TLINK.EXE`, `LIB` and `INCLUDE`; TASM 2.0, in a directory that `EXHUME_TASM` names (without it what is not C is copied and not written as assembler); the decompiler, and its compiler library (`TCC101_LIB`); node, for the DOS that links.
4. **The smallest `exhume.toml`**, in a directory of its own with the EXE:

        [project]
        name = "game"

        [binary]
        exe = "GAME.EXE"

        [toolchain]
        profile = "borland-tc101"
        home = "/path/to/TC"

        [exe2c]
        decompiler = "/path/to/the/decompiler"

    No switch has to be known. The memory model is read from the EXE, and `-G`, `-O`, `-Z`, `-N`, `-k-`, `-1`, `-Y` and `-y` for each file from its code. `c_opts` is only for a file that shows nothing.
5. **Run it without a step.** `python3 tools/exe2c.py --config exhume.toml` goes through all of them, and what it finds is in `build/exe2c`: `report.md` first, then `files/` (C), `asm/` (assembler) and `link/all/run` (the EXE).

It can be stopped at any time, and the same command goes on where it was (below). The steps, for one that is run by itself: each needs what is in the second column to have been written.

| step | needs | gives |
|---|---|---|
| `objects` | the EXE | the objects; deletes what the output had |
| `switches` | `objects` | each file's switches |
| `decompile` | `objects`, and `switches` for the right ones | `src/`, `exe2c.json` |
| `judge` | `decompile` | which functions match |
| `files` | `decompile` | `files/`, `files.json` |
| `assembler` | `files` | `asm/` |
| `link` | `files`, and `assembler` where bytes are not to be copied | `link/`, `link.json` |
| `source` | `files`, `assembler` and `link` | the user's directory, `[exe2c] source` |
| `control` | `judge` | what the checks see |
| `report` | `decompile`; it has of the others what there is | `report.md` |

A step without what it needs says which one writes it and what to run. A step that fails says so, the others go on with what there is, and the command ends with an error that names it.

## How long it may take, and what is kept

The decompiler's search has an end in compiles (`budget`), and still a function can keep it for hours. So each job has a limit of time too:

| `[exe2c]` | option | seconds | of what |
|---|---|---|---|
| `limit` | `--limit` | 600 | a function |
| `trial_limit` | `--trial-limit` | 150 | a function, for one trial of the switches |
| `file_limit` | `--file-limit` | 600 | a file as a whole |

0 is no limit. Measured on 39 open programs, by the clock of a machine with other work: of 3,803 functions the longest took 126 seconds, and the longest one that came back exact 93; of 14,164 trials the longest took 54; of 458 whole files, 25. The limit is of the processor's time and not of the clock on the wall, so that a machine with other work gives the same result.

- **What passes the limit** is `INCOMPLETE`, with that reason; so is a function that brings its process down. A process of its own is ended for it (`tools/workers.py`), and nothing else is lost: its file is written without it, its neighbours have their C there, and its own bytes are assembler in the link. It is not begun again under other switches, nor in the steps that follow. In the worst case a function costs one trial and one search: 750 seconds of one processor.
- **What is done is kept as it is done**, in `<out>.answers`, by all that decides it (the object, the switches, the decompiler, its library). A command that was stopped, run again, takes from there what it has: also `objects` from the beginning, since the same EXE gives the same questions. The functions that passed the limit are kept with it, and are asked again only with a longer one. `--fresh` takes nothing from there; the directory can be deleted.
- **A line every half a minute** says how many are done, and which one is the longest at work.
- **It takes all the cores but one.** `TCC101_WORKERS=4` in the environment makes it four processes at a time.
- **What depends on the clock is told from what does not.** Every result that a limit stopped has `late` in `exe2c.json` or `files.json`, the steps name them, and the report counts them. When there is none, the result does not depend on the machine. `tools/sieve.py` keeps no answer that the clock gave: another run asks again, and its `result.json` has their names (`late`), so that two runs that differ in one can be told from two that differ in the stage.

## What a project gives

- `[binary] exe`. `listing` and `dgroup_para` are used when they are there. DGROUP is otherwise read from the startup code. The listing only adds places where a function may begin.
- `[toolchain]` with the `borland-tc101` profile, its `home` with the `LIB` and `INCLUDE` directories, and `c_opts` with the switches. The memory model (`-ms`, `-mm`, `-mc`, `-ml` or `-mh`) is read from the EXE, whatever `c_opts` says. The other switches in `c_opts` are used only for a file whose code does not settle them.
- `[exe2c] decompiler`, or the environment's `EXHUME_DECOMPILER`: a directory with `tools/decompile.py` and `tools/objview.py`. The stage calls `objview.Object(data, opts)` and `decompile.decompile(ob, name, opts, budget)`, and reads `verdict`, `text`, `score`, `why`, `gotos` and `compiles` of the result. A decompiler whose `Object` has a parameter `strings` also gets the offsets in the object's `_DATA` where a string surely begins; the stage looks at the signature, and calls one without it as before. The same goes for a parameter `constants`: the floating constants, as pairs of the offset in `_DATA` and the size in bytes (4, 8 or 10). The step `files` calls `whole.whole(ob, opts, budget, results)`; a decompiler without it gives no files. `names` of its result are the new names it needs for public variables: the stage joins the files' (`whole.join_names`) and calls `whole` again, with the joined map, for every file that has one of those variables. Its C includes Borland's headers: `tools/includes.py` makes a root with `INCLUDE` and `INCLUDE\SYS` in the output when the toolchain has them loose beside `TCC.EXE`, and every compile of that C uses it.
- The tc101 port's library (`TCC101_LIB`, docs/config.md, `native`) and a DOS.

Last measured with the tc101 decompiler at 4ae6c3f.

It does not read C sources, target tables or symbols.tsv.

## What it writes

In `[exe2c] out`, default `<build>/exe2c`:

| file | what |
|---|---|
| `objects/M<start>.OBJ` | one object for each file found. A zero byte with which the linker aligned the next `_DATA`, behind a pool that ends at an odd address, is not in it |
| `objects/M<start>.strings` | the offsets in its `_DATA` where a string surely begins, in decimal, one per line; empty when there is none |
| `objects/M<start>.constants` | its floating constants, `offset size` in decimal, one per line; only those `doubts.tsv` has nothing about |
| `modules.tsv`, `switches.tsv` | where each file begins and why, between which functions the limit could also lie, its switches, and the ones the code does not settle |
| `limits.tsv` | for each file, the run of functions its first is among, `shown` or `likely`, and by what, or `tried`: the decompiler finds these functions only under other switches, which is no proof of a file; and `unknown`: the runs with any of which one more file could begin, and nothing in the EXE says so |
| `data.tsv` | what each file has in `_DATA` and `_BSS`, in order: where its parts begin and end (`shown`: the place, and that it is this file's; `likely`; or a `range` that holds the place), each variable with its size at most, its name, and whether another file uses it, the strings, constants and arrays' values, and the bytes nothing refers to |
| `functions.tsv`, `names.tsv` | every function and every name, with how many places hold each address |
| `doubts.tsv` | each value that could be an address or a number, each text that could be a string or a variable, what it was taken for, and why |
| `symbols.tsv`, `constants.tsv` | for `verify.py`: the address of every name, and the places that hold a floating constant |
| `src/F<start>.C`, `exe2c.json` | the C and the verdict of each function |
| `files/M<start>.C`, `files.tsv` | each file as a whole; the decompiler's verdict, the EXE's, how many of its functions, bytes of `_DATA` and places in `_BSS` are right, and the first differences |
| `newnames.tsv` | the variables that have another name in `files/` than in `objects/` and `src/`, so that the compiler lays `_BSS` out in the EXE's order |
| `asm/*.ASM`, `asm/*.OBJ` | TASM source for each object of the link that is not from right C, and what it assembles to: `M<start>` a file, `G<start>` code between files, `SEGMENTS` the program's segments behind the library's. The object has the functions that come from C, the source has room for them |
| `asm/assembler.json`, `asm/names.json` | for each source its bytes of instructions and of data directives, by what shows them, whether the link takes it and else why not; and the names that the search for code gave to numbers in the bytes |
| `link/`, `link.json` | the objects, TLINK's response file and map, and the EXE; whether it is the original, the bytes that differ, and in `sources` where the bytes of the image come from: C (`C_in_other_files`: of functions in files that are not right as a whole), assembler (instructions, data by reason), the library, and **the bytes that are copied from the original** |
| `doubtful.tsv` | the constants of matching functions that nothing shows to be a number or an address |
| `control.json`, `faults.tsv`, `control/` | the controls: their results, and the objects they build, which are never those of the results |
| `report.md` | all of it in tables |

## How the objects are found

The head of `exeobj.py` says what in the compiler, the linker or the EXE format each step rests on. In short:

- **Addresses.** A direct memory operand is one. So is a constant written as a word though it fits in a byte. In far data the offset goes together with DS. In near data the use decides: loaded into something used as a pointer, or passed to a parameter that is one. When what is next to a constant does not tell, `tools/typeflow.py` follows it through the program: a variable, a parameter, a member of a structure and a function's result have one type each, so a constant kept where another function reads a pointer is an address, and one kept where another multiplies is a number.
- **Functions.** What is called, also from the cases of a switch the compiler made (`tools/compiled.py` reads its table), what has a frame, and what lies behind a function of the compiler's: it leaves no byte between two. A function without a frame is taken when its code does nothing the compiler never writes. A function that never ends has its exit code all the same, and it counts as its own. The bytes of an entry inside a module of the library, or inside an instruction or a switch's table of the function in front, begin nothing (`within`).
- **Two words, one value.** Two words side by side are one value of four bytes where the code treats them so: added with carry, loaded or stored in the pair of registers the compiler uses, or tested together. When such a value is copied to a far place the pair is another one, because AX has the segment: the high word is loaded, then the low one, and ES is set once for both stores (`fourbytes`). For two variables ES is set before each. A word through ES beside one through DS is always another variable (`oneway`; in huge, `extern` in front of one definition and not of the other gives that).
- **Strings.** The compiler puts a file's strings after its variables, end to end and in the order of the source. A text in that place which code only points to is a string. A string that does not read as text (`"\037\213"`), or that code reads a letter of (`"-"[0]`), is known by its place: between two strings of one function, or where a string ends at an odd address, since a file's data begins at an even one. In near code a pointer in the data can equal a function's address: it is the text's when the text begins where the one the word before points to ends, and ends where the next word's begins, because the strings of one array are laid in its order. All of these are in the `.strings` list and have no name, so the decompiler writes them as literals. One with a doubt (the first text after a variable, which an array of characters would look like) is in `doubts.tsv` and not in the `.strings` list.
- **Files.** Two functions whose code shows different switches are of two files, and so are two strings with a variable between them. `-G`, `-O` and `-Z` are settled by decompiling each function under every setting its code allows. `-Z` shows in no single instruction, so it is tried under each of the others. The files are then the way to cut the program that leaves the fewest functions against their file's setting; a function exact under another setting and not under its file's counts for more than one cut. Where several settings fit a file equally, the functions not found are tried under each, and the file takes the one with more exact functions, if it has more.
- **Floating point.** The linker turns the instructions of the 8087 into the emulator's interrupts; `tools/tcfloat.py` puts back the compiler's bytes and fixups, along the code that is reached. A file's floating constants stand among its strings, one copy of equal ones for the file, so a file reaches at least to the last function that reads its constants. A place the 8087 only reads is taken for a constant when nothing in the program can change it; beside an array that an index or a pointer walks it is taken for a variable, and `doubts.tsv` says so.
- **Large and medium model.** `tools/farcode.py`: each file has a code segment, and the relocated words name it, so the files' limits are exact, and so are the addresses of functions.
- **Hand-written segments among the files** (medium, large, huge; `handmade`, `tools/handcode.py`, whose head has all of it). A file of assembler has a segment of its own there, and no frame need show it. Three things in the EXE do: every relocated word is the paragraph where a segment begins, and what lies before the last code is code; the table of relocations gives each place by the paragraph of the segment that holds it, so that a segment nothing calls is seen too, and between two such places one ends and the next begins; and a file of the compiler's is its functions, one behind the other, so that a byte in none of them is not its. A segment begins in the sixteen bytes from its paragraph: where something calls it, or where the file in front ends (`shown`), or behind the zero that aligns it, or at the first function of the compiler's (`likely`). Such a segment is given to the link under its own name and alignment, and to the step `assembler`. The table is used only where it is shown to be the linker's (`tools/reltable.py`). Two hand-written files of one segment, or one that nothing names and that has no relocation, are not told apart: they are one source, and the EXE is the same.
- **The linker's own table** (`tools/reltable.py`). The table of relocations says which words are relocated, whoever wrote it. The linker's says two things more: the paragraph of the segment that a place is in, and, by its order, the object. Each is used only when nothing in the EXE denies it and something confirms it. The start-up's places are in the first segment, no place is given by a paragraph below the last named segment that begins before it, and some place is given by the paragraph of a named segment with more than 15 behind it; and the start-up comes first, with its places as they are in `C0x.OBJ`, the files' segments in their order, and the library behind all files' data. That holds for the EXEs of all open programs that TLINK has written here.
- **Huge model.** `tools/hugedata.py`: the code is as in large, and each file has a data segment too (below).
- **By its segment.** In compact and large a class's static member is reached by its segment and offset, also when it lies in DGROUP. DGROUP's paragraph loaded into ES, or beside an offset, makes the offset an address (`farnear`). In the C of a whole file such a variable has an `extern ... far` in front of its definition, which gives the same code; the file is equal only where the decompiler has C for every use of it (not for its address, nor `+=` on a far `long`).
- **Library.** Its modules are recognised by their bytes, and their own fixups name the functions and variables they use.

The library's data begins where the first of its modules has its own, the emulator's FPINIT included. A module counts only where all its code is found, and only if its data comes in the order of the code, as the linker lays both: one that disagrees with the rest does not move the limit.

A trial has few compiles. A function exact under other switches than its file's is therefore tried under the file's with all the compiles a function may take. If it is exact there too, it shows nothing. If not, it is of another file (`firm`), even alone between two functions of the first. A function exact under no setting says little: how near it came is where the search stopped. Where only that is between two settings of a file, such a function is tried under both with all its compiles first (`leaning`).

A class's static data member that a file declares and does not define is no public of that file: the compiler writes a common variable, and the linker gives it its place. The near ones lie end to end, with no alignment between them, in a segment of the linker's own behind the library's last `_BSS` and before `_BSSEND`; each far one has whole paragraphs of its own between DGROUP and the stack (in huge, behind the stack). The stage takes what lies there for common variables and gives them to the link in an object of their own, `COMMON.OBJ`, in the order of their places (`common`). One that a module of the library declares too would be laid a second time by the link: it gets an absolute name instead, as a file that defines the member would give it. The assembler's `COMM` gives the same record, and is laid the same. The EXE does not say which file declared one, nor how many lie in a place nothing refers to: such neighbours come out as one variable, at the same places.

`--without RULE,...` leaves rules out, to measure them (`exeobj.RULES`). A rule stays only if it finds more and loses nothing. What the stage infers without a rule of its author's has a name in `tools/rulebook.py`, with the numbers in the code; `tools/sieve.py` measures a program with rules off or a number changed (next section), and `tools/tests/ruleprogs.py` has small invented programs where a rule has to act, or must not, with the ones where it is wrong today.

## Testing a change of the stage

A change of the stage, the decompiler or the judge is tested on every program there is. `tools/sieve.py programs` does it at the price of what the change reaches:

    python3 tools/sieve.py programs LIST.toml --out DIR --cache CACHE --processes 5        what has changed
    python3 tools/sieve.py programs LIST.toml --out DIR --cache CACHE --processes 5 --full  everything, from nothing

The list is a file of the project's: a `[[program]]` for each, with its configuration, and its true objects if there are any. The head of `tools/sieverun.py` has its fields and all the options.

- **Where it writes.** Only in `--out` and `--cache`. A configuration's own places for what tools make (`build`, `src`, `targets`, `symbols`, `matched`, `map`, `queue`, `[exe2c] out`, `[rebuild] out`) are not taken, absolute or not: the results of a program are in `DIR/NAME/build/exe2c`. What is needed for a while is in `.tmp` there. So several runs can go at the same time, each with its own `--out`; they may share the cache.
- **What is kept.** Each answer of the decompiler, the judge and the linker (the assembler's are not: it is asked each time a program is run), under a key made of the question and of who answers: the code (without its comments), the compiler library, the headers, the linker, the emulator. `tools/answers.py` lists which of them each kind of question has. So a change of the judge asks the judge again and not the decompiler, and a change of a comment asks nobody. A program for which nothing has changed is not run at all: its result is taken from the run that has it, and the output and the summary name that run.
- **What is asked all the same.** A key can only have what somebody thought of. So every run asks 300 of the kept answers again, chosen at random, and all those that changed in the run before, each from what the cache has of its question and nothing else. A fault that is in one of a hundred answers shows 19 times in 20. A single bad answer among N shows with a chance of 300/N, which the run prints. An answer that is another one makes the run fail.
- **When a full run is needed.** After such a failure, and when `tools/answers.py` changes: the command then runs nothing and says so. A changed library, toolchain, decompiler, judge or stage needs none, and the run says that too.
- **Order.** What changed in the last run, then the cheapest. A tool that fails, or a link that was equal and is not, stops the run (`--go-on`: not). Counts that change are printed and do not stop it. A run that stopped or failed says so, and leaves the next run no results; the answers it was given are kept.
- **`DIR/summary.json`** has the commit, the hashes, the sample, and the counts of each program. What is not known is null. A program with `totals = true` in the list has only its totals there.
- **The cache** is one directory for all runs. Several may write to it at a time, and one that is cut leaves no half answer. `tools/sieve.py clean --days N` removes what no run used in so many days.

`tools/sieve.py stage` runs one program with the same cache.

## What to trust

- A match means that the code and data agree with the EXE and that every name is at its address.
- **Not every function was the compiler's.** One that has no right C, and that something shows to be hand-written, is counted apart (`hand` in `exe2c.json` says what shows it) and is no failure of the C: an instruction or a use of a register that the compiler does not write (`tools/compiled.py`), what the function does behind its own `pop bp`, `leave` or `pop ds`, where the compiler has only the rest of the exit code in every model and under every switch, a POP of what the function did not push, an end that runs on into what lies behind, or, in the models with far code, a segment with bytes that are in no function. This is asked only after the verdict, so no function that matches can become one: C has `__emit__`, `_AX` and `geninterrupt()`. Hand-written code that does nothing of the kind is counted among the compiler's. Of the 8,414 functions of 73 programs, all C, none does such a thing.
- **A missing fixup does not show in the bytes.** Where the objects lack one, the C has the address as a number and still matches. The judge therefore counts apart, as doubtful, every matching function that makes a pointer of a number inside DGROUP, or holds a constant that could be an address or a number and of which nothing in the program shows which (`doubtful.tsv`). Most of these are numbers: a value passed on to assembly code, or stored and never read. A clean match is one with none of them. `control` measures what that search and the other checks see: it plants missing, invented and misplaced fixups, writes a number where the code reads a floating variable, and changes switches.
- An address held in only one place of the code or the data has one witness. `report.md` counts them.
- Two adjoining files with the same switches and no strings or variables between them look like one. The C of their functions does not depend on it.
- One function may compile the same with or without a switch. The switch is known for the file, through its other functions: one whose code excludes the other setting, or that comes back exact under one setting and not under the other. Where no function does, `switches.tsv` says the switch is not settled. That a file was compiled without `-Z`, or without line numbers, is never settled. Which signs prove a switch is below ("The switches of a file").
- Near a file's limit a function can be put in the neighbouring file and get its switches. `limits.tsv` says between which functions the limit lies; the one taken is a choice, by the variables the functions use.
- In small and compact, what shows a limit (`tools/filecuts.py`) is a switch that two functions' code has set differently, a variable behind a string, and the zero byte the linker puts between two files' strings. Two files without any of these stay one, and `limits.tsv` has the place as `unknown`. A pool whose strings meet at an odd address is of one file.
- A file's `_DATA` begins right behind the strings of the file before (`tools/filedata.py`); where that one has none, and in all of `_BSS`, only the uses of the variables say something, and a variable that several files use can be of any of them. The order of the EXE's relocation table says more: the linker writes it object by object, an object's code before its data, so a pointer in `_DATA` comes between the code of two files, and one that goes up in the table where a record would go down begins another file's part. An unpacked EXE's table says nothing of this, unless the unpacker kept the order. A variable's size is known only as "at most": up to the next thing something refers to. That a variable only its file uses is `static` does not show, nor do the names, nor the order of names on which the compiler's order in `_BSS` rests.

- **Floating constants.** A function compiled alone has its own copy of a constant that the original file already had, so its `_DATA` lies in pieces. `verify.py` (`tools/fconst.py`) compares each constant where the EXE reads it, and accepts it only from a place `constants.tsv` lists. The same bytes in a variable are not enough: `v[1]` of an array that something else changes holds 0.3 too. A place with a doubt gives a doubtful match, never a clean one.

`tools/tests/objtruth.py` compares recovered objects with the compiler's own, for a program built from known sources.

## The switches of a file

What the compiler does under each switch leaves signs in the code. Some can come from nothing else, and one of them is enough; others have another explanation in the source, and those only make a first guess (`exeobj.signs`, whose table has the compiler's lines).

| switch | proves it | proves the contrary | shows less than it seems |
|---|---|---|---|
| `-k-` | a function with no frame | a frame that nothing uses, of a function that is called by name and given nothing | the same frame when nobody calls the function by name (a callback, `main`): under `-k-` a function has it for a parameter that it does not use. And of a far function it proves "no `-k-`, or `-Y`": with `-Y` every far function has a frame |
| `-N` | the stack check, with a frame or without | its absence, but in an interrupt function | |
| `-G` | `add sp,4`, or two `inc sp`, behind a call | a `switch` of ints that searches a table; `ENTER` | `pop cx` behind a call is also a saved register that comes back |
| `-O` | nothing | a jump to the next instruction, or code that nothing reaches | the same behind a conditional jump to that place, or into a loop that begins there: what stood between was taken out after the jumps |
| `-Z` | nothing: only a function that is exact with it and not without | nothing | |
| `-1` | `ENTER`, `LEAVE`, and `PUSH`, a shift or `IMUL` with a number | `mov sp,bp` at the end of a function with locals; a number that goes through AX to be pushed | a shift whose count goes through CL |
| `-Y` | `inc bp` in front of a near function's frame; the file is overlaid; with `-1`, a frame with locals and no `ENTER` in a file without `-G` | a near function without that, a far one with no frame, `ENTER`, the address of the file's own function by CS | that address as a relocated word: a function declared above has it either way |
| `-y`, `-v` | with `-O`, two equal ends left apart, a call or a change of a variable by a number, one behind a conditional jump that goes where it goes on; a function that is exact with it and not without | nothing | other equal ends left apart. Ends that were joined: with line numbers most are too |

A file with no proof of `-N`, `-k-`, `-1` or `-Y` has the switch in the last column of `switches.tsv`. It gets what the signs hint at, else what `c_opts` names, else none, and not what the other files have: a file that has such a switch nearly always shows it, and one that has not often can not. Only where at least two files prove a switch, and none proves or hints at the contrary, is it the guess for the rest. In large, medium and huge most files show nothing of `-Y`, and then those with no other sign show nothing of `-k-` either. Mostly this costs nothing, since such functions are the same bytes both ways.

**Line numbers** (`-y`, or `-v` for the debugger) change code only together with `-O`. The compiler then puts a mark at each statement, and a mark counts as code where `-O` joins equal ends. In `if (a) { if (b) f(); } else { g(); f(); }` the two calls of `f` are one without them and two with them. Where nothing separates the end from its jump, as without the inner `if`, both ways give the same. `-y` and `-v` give the same code in every model and with every other switch, so the stage cannot say which a file had. It writes `-y`, which only adds line numbers to the object. `tools/joins.py` has the sign and what else explains it. A function that is not found, and whose code has two such ends, is tried with them; so is one that only comes near and has a jump, once, since not all that they change show such ends (19 of 21 functions did in five real programs compiled with them). Then come the functions of its file whose code they could change. In a file where they change nothing, `switches.tsv` has `-y` as not settled, and nothing is lost by it.

A function with a frame that nothing uses, in a file under `-k-`, has a parameter that it does not use. The decompiler does not see it, so it is asked for the function without `-k-`, and the C gets the parameter (`int unused`), alone and in the whole file. How many there were, and of what type, does not show.

`tools/tests/switchtruth.py` measures all this: it builds programs from invented files, each under switches that a seed chooses, in the five models, and compares what the stage says of each file with the truth, and what a wrong switch costs in functions.

## An EXE that was unpacked

An unpacker writes a header and a table of its own: offsets of 0 to 15, or of a whole 64 KB, or all entries under a few paragraphs, sorted or not, and an image filled up to a paragraph. The stage does not know the tools. It asks whether the table is the linker's and whether the header is (TLINK's has its mark, whole pages of 512 bytes, and the table at 3Eh), and where it is not, it leaves alone what only the linker would have said. The step `objects` and `report.md` say that the table is not the linker's, what shows it, and what is then not known:

- **a file that nothing outside it calls or names**, hand-written or in C. It is taken for a part of the one in front. That one is then not right as a whole, though its functions match as before
- **the order in which the linker met the files.** Where a file's `_DATA` begins rests on its strings and on who uses its variables, and nothing shows that a copied file is really two. Some unpackers keep the order, and then it is used
- **in huge, where the last file's data end.** Zeros at the end of a filled image are taken for the filling, but for those of a variable that something reaches
- **in huge, how long the last far variable is**, since the header's memory says it

The rest is as with the linker's EXE, and the link is equal with the header laid out again. An EXE whose table names places behind the end of its image, or that has no relocation, is refused in words: it is cut, or it was not unpacked well.

With overlays, the block behind the image says where in the file the linker's table of segments is, and a shorter header makes that number wrong: the table is found from where the image begins, and an EXE that has none there is refused. The header of an EXE with overlays is not laid out again: its link is compared as a whole and is not equal, and the line on the image and the relocations says whether more than the header differs.

## Whole files

`files.tsv` has two verdicts for each file, and they do not say the same:

- The decompiler compares its file with the recovered object: IDENTICAL, HOLES, FUNCTIONS, JOINED, PARTIAL, ASSEMBLER. A wrong object that it reproduces is IDENTICAL.
- `tools/wholefile.py` puts the compiled file where the EXE has it, resolves the fixups as the linker would, and compares with the EXE: `equal`, `order` or `differs`. The recovered object is not used, only the places and the addresses of names.

`order` means: the same variables with the same sizes (checked one by one, but for a byte that aligns the next), `_DATA` and the functions right by name, and only `_BSS` in another order. Turbo C++ orders variables without an initial value by its table of names, so the order is in names the EXE does not have. The decompiler has to choose them, and gives them in two passes (above).

An address the linker counts from a segment is judged from the frame the object names, not from the segment the target lies in. C that takes another file's function for an array counts it from DGROUP: it can compile to the right bytes and not link.

A file that is not right takes nothing from its functions: a match is a match of the function.

## The assembler of the rest

The step `assembler`, between `files` and `link`, writes TASM 2.0 source for what has no right C: hand-written code, files whose C is not exact, their data, and the segments behind the library's. It works in every memory model and for overlaid files, because it starts from the object with the EXE's bytes that the link would otherwise take: segments, publics and fixups are known there.

**Code or data** (`tools/codemap.py`, whose head has the whole list). That bytes decode shows nothing. An instruction is one that the processor is seen to come to: from a function that `exeobj.py` found, from the library's code or the start-up's tables, by a call, a jump or by running on, through an interrupt's vector, through an address that the code pushes and returns to, or through a table that an indirect jump reads and whose length a compare in front of it gives. These are `shown`. A pointer that the data or the code holds, a table with no such compare, or a relocated word where `mov AX,PARAGRAPH; mov DS,AX` has its own, only makes code `likely`, and only if it reads as code to every end: such bytes are written as instructions and **counted apart**, since nothing proves them. A path ends behind a call to a routine that takes its own return address (it has its arguments there, often text), at what no 8086 to 80386 has, and where a relocated word would be cut in two. All else is data, under a comment with the reason, and `nothing shows what this is` is one.

**Routines that nothing seen calls** are among that, and have a class of their own, `unseen`, counted apart from `shown` and from `likely`. A stretch is one when nothing names it and it is routines from its first byte to its last: every byte belongs to an instruction, and none is one that routines hardly ever have; each routine ends with a return or a jump, and the last where the stretch does; every branch comes to an instruction of theirs or to known code, and a far one is relocated; none takes from the stack what it did not put there; and, since text and small numbers read as code too, a third of a routine's opcodes are from 80h on (loads, stores, calls, ports), no eight characters in a row can be printed, and it has three instructions besides its ends. Whoever reads the source finds `; code, unseen` above them. It is no proof. How far to trust it is measured in each program, with a control that needs nothing but the EXE: the same is asked of the program's own data in DGROUP, from every place up to the next one that the code names, as it is and with a return put behind it, and every yes is wrong. The step and `report.md` say both numbers. In eight programs of ours that was 26 of 39,040, from 0 to 1.3% in each, and by the same rule 682 of the 742 functions known in the seven that are not made of floating point read as routines (a routine with an instruction of the 8087, or of its emulator, is not taken). The control does not see data of a kind that DGROUP does not have, such as pictures kept in the code: of 6,000 runs of 2 to 30 random bytes with a return behind them, 164 read as a routine, the short ones first. What fails the test stays data, though some of it may be code.

**The source** (`tools/objasm.py`, on `asmgen.py`'s generator) has an address by its name wherever the object has a fixup. The copies lack those that the EXE does not relocate and no function of the compiler has, such as a near call from one piece to another: the search finds them, and gives them to the object first. A number that could be an address and that nothing shows to be one stays a number. An instruction that TASM writes with other bytes is written as bytes, with its text beside it, and counted as `encoding`.

An address is written whole. When the code names the second word of a far one, its two words are written one by one; a name inside a word is said by its distance from the last place in front (`equ $+3`).

**Functions that are right in a file that is not.** Their C is used all the same. The source leaves room for each, under its name, and says so; `objasm.py` puts what the compiler makes of `files/M<start>.C` there, in the assembled object, with every address it names written as the program's. It does so only where the object then says the same as the copy, so in the large models a function that calls one that is not in the C stays assembler: the compiler calls that far. The file's data stay the assembler's, with the strings of these functions, which have to be the same in the C. TLINK alone can not do this, since two objects can not share a file's segment in turns.

**What proves it.** The source is assembled, and its object compared with the one it was written from in everything the linker sees: segments, bytes, publics, and each fixup's place, kind, frame and target. Only an object that says the same is linked. If the link then differs from the EXE where the link with copies does not, the object is left out. A source that fails either way is kept, the reason is in `assembler.json`, and its bytes are copied. TASM orders the fixups of a record by their place and the compiler the other way round, and that is the order of the EXE's relocations: where the EXE's table shows another order than the assembler's, and for overlaid files, the object is laid out again with the same content, and the step says how many were.

Without `TASM.EXE`, in `[toolchain] stage` or in the directory that `EXHUME_TASM` names, the step writes nothing and the bytes are copied. `rebuild.py` with `asmgen.py --plan` remains the way to assembler for a project that has an IDA listing.

## The link

`tools/relink.py` gives TLINK the start-up module, the files in the EXE's order, and the libraries. A file that is `equal` goes in as compiled C. Any other goes in from its assembler, and so does code that is no compiler's, between files or in segments of its own behind the library. Where there is no assembler that says the same, an object with the EXE's own bytes takes its place. **Those bytes are copied, and an equal EXE says nothing about them**: every result has their number beside it. An equal EXE does not prove either that the assembler has code and data told apart rightly: the bytes are the same both ways, which is why the reasons are counted. An EXE that was packed and unpacked has a header no linker wrote; `rebuild.py`'s `restyle_header` lays it out again, and the result says what it changed. Its table of relocations is taken as it is only when `tools/reltable.py` shows that no linker wrote it, and has to have the same places; a table in another order than the link's that could be a linker's is a difference, and the link is not equal.

**What cannot be linked as it is** does not take the rest with it (`Mends`). TLINK names the module and the symbol in each of its errors. A file whose C names something that is nowhere goes in as its bytes; a name that no object has is given as the number it is in the EXE; of two objects that define one name, the one that does not have its place goes without it; an object that cannot be placed otherwise has the EXE's numbers in the place of names. The link is tried again with that, up to twelve times. Each such thing is said with TLINK's words, is in `link.json` (`mended`), and is a thing to repair in the stage: the EXE can be equal with it, and the sources are less than they could be.

What else TLINK puts in an EXE, and the link has to give it (`tools/linkparts.py`, `tools/libplace.py`):

- the rows of the start-up's tables that name the program's functions (`#pragma startup`, a C++ file's constructors), copied: 6 bytes each
- far variables, also those that nothing names. One link shows how many paragraphs are missing before the first that is named, and the second has them
- data behind the stack, in a class C0 does not know
- WILDARGS.OBJ, which is in no library: the EXE's table has a row for it
- GRAPHICS.LIB and the old streams' library
- library modules the search cannot tell: shorter than 12 bytes (`kbhit`), with another's code (`delete`), or with only data (`_ctype`, `_fmode`). They fill what is between the modules that are known, when exactly one row of them does
- `/i` when the image holds the uninitialised data, as after `/v`. The debugger's names behind the image are not made: such an EXE has an equal image and is not equal

A copied file has its relocations in the EXE's order. So the order does not show any more that a copied file is really two: the link says which copied files have an order that the compiler gives no one file.

**A control's link is not mended** (`relink.as_it_is`): with the fault mended there is nothing left to see, and what was mended would stay in `mended.json` for the next link. A change that the linker refuses shows nothing of the comparison, and another is tried, up to six of a kind. Then the control is said not to have been tried, with the reason. One that is linked and not seen makes the step fail.

Its control changes a constant, exchanges two variables and changes an initial value, one at a time, in the C of a file that is right, links again, and must see each: the image is compared with the one linked without the change. A program without a file that has one of the three says so. In the assembler it changes the number of one instruction and one datum, and in the C of a function that the assembler leaves room for a constant: the EXE has to differ in that byte and in no other. Where the link is equal, the byte is where the original has it. Where it is not, what lies before can have another length, and the linker's detailed map says where this link has the segment (`relink.laid`); an overlaid file's code is not in the map, and its stub says it. Where neither says it, one byte that differs is taken, and the control says that its place was not checked. Not seen, and seen in another place, are two messages, and both make the step fail.

## The user's directory

`source` writes it (`tools/srcdir.py`), and `tools/srcbuild.py` builds it; the head of each has the details.

- **What a part is.** A file that is `equal` is its C and nothing else. A file with only some functions right is two: the C of those, with every variable `extern`, and the assembler of the rest, which has a line of room where one of them goes. The builder compiles the C, takes each function and its strings out of the object, and puts them in their room, so that nothing changed gives the same object. A function that the C defines wins over the assembler's of the same name; one that the assembler does not have goes behind the others. All else is assembler alone.
- **What is not the program's own** is in `original/`: the facts that the build compares with, the names that the link gives as numbers, and the objects that have no byte.
- **Nothing is given that was not built.** The step runs `build.sh` once, and gives the directory only if its EXE is what the step `link` had: the EXE is compared, not only what the build says of it.
- **What the C of such a file declares** is read by the grammar (`tools/ctext.py`): where a declaration ends, whether it is a function's body that follows, which names it has. What can not be read is an error, and never a guess. Then the compiler is asked: the object of that C may define the functions that it is for, the empty ones that stand for others, and nothing else.
- **One file does not cost the rest.** A piece whose C and assembler can not be written together, or with which the directory does not build, is written once more in assembler alone, with its C in `other/`. For that the steps `assembler` and `link` are done again without it, and have to give the same EXE. (Where the link is not equal they can give another, since the assembler follows the original's bytes: then the piece's object is given.) If its assembler does not build there either, its object is given. Which piece it is, the errors say by the names of the files; when all is compiled, each object is compared with the one that was linked. The step names each such piece and why, and `README.txt` has it. It fails only when the directory does not give the link's EXE even so.
- **Whose it is.** `original/facts.json` has the sum of every file as it was written. A directory where one differs, or with a file more, is the user's: the step leaves it. In the output, `written.json` has the same for `files/`, `src/` and `asm/`: no step but `report` runs when one of those was changed, since `link` takes the objects and not the sources, and the steps before it write them again. `--discard` goes on.

## The large model

What changes for the C: a function of the same file is called with `push cs; call near`, another file's with `call far`. One function alone in its file would have the second for both. So its C keeps the empty stand-ins the decompiler writes for the others of the file, and the judge takes the function out of the compiled object (`tools/objwrite.py`, `alone`), with every reference to a stand-in made one to an external, before `match.py` and `verify.py` see it.

## The huge model

A file's data is one segment, `FILE_DATA`, in no group: its variables with a value, then the others as zeros, then its strings. There is no `_BSS`. Every function loads DS with it at its entry, also one that uses no data, and what another file or the library defines is reached by its own segment and offset. So the EXE says more than a large one does (`huge`, tools/hugedata.py):

- the paragraph a function loads is its file's, and the file's data begins in the sixteen bytes from there
- a text with a variable of the same file behind it is an array of characters, since the strings are a file's last. What reads as a text itself, or a number that is only read, does not count as that variable
- a file with no function has a segment that nothing loads into DS. The relocated words name it, and its data go with the file before, as a segment of their own in the copied object
- a small number is an offset of something in every file, so it is an address only where DS is stored or pushed beside it, or where it is compared with one
- the variables that no file defines (`common`) lie behind the stack, since `C0H.OBJ` does not name their class, and the EXE's header says where they end
- an address outside the file's own data has its segment beside it, and the relocation of that

The stage has one space for all data, counted from DGROUP: `_g_1C90` can be offset 0 of a file's segment, and an address can have five digits. `symbols.tsv` and `constants.tsv` have a file's own data by its segment, `PPPP:XXXX`.

What changes for the C:

- The call of a far function that the file defines above is a near one behind `PUSH CS`, four bytes, and of any other a far one, five. A function that is left out of its file, for want of C that is right, would so take away those that call it: in the large models it has an empty function in its place (`wholefile.stand_ins`), where more functions of the file are right with it.
- The compiler reaches a variable by DS when it met the definition first, and by its segment when it met an `extern` first, also in the file that defines it. The objects therefore name a variable reached by its segment as external, and the C of a whole file gets an `extern` in front of the definition exactly where the code has that (`declared`). An array is different where an index goes into it: the `extern` counts only up to the definition. So where a function has an index into the file's own array by its segment, the C defines that array, and what lies behind it in the data, below that function; and where a function has one by DS, the array has a definition above it (`below`).
- A function alone in its file defines the variables it reaches by DS, and they stand elsewhere than in the original. `verify.py` takes each by its name (`own_variables`), as it does with an `extern` in the other models.
- A variable of another file that is declared `near` is reached through DS, which has this file's segment, at the offset it has in the other's: the linker knows no better, and the program reads some other place than its source says. What shows it is an offset behind the file's own data (`nearextern`, tools/hugedata.py `near_others`). It is of the file that has a variable beginning there; if several have, of the one with the most of such offsets, and `doubts.tsv` says so; if none has, of the only one that can be long enough; else of none, and that is said. An offset inside the file's own data is the file's, unless a pointer is loaded from it and the EXE has a number there that the linker did not relocate. `verify.py` takes such a variable where its offset is exactly the word in the EXE and this file has no name at that place (`near_of_another`).

With overlays the EXE says more still (`filerows`, tools/hugedata.py `link_order`). The table of segments that the linker writes for the overlay manager has a row for each file's data, in the order of the link, also for a file with no function and for one with no data at all, and an overlay's code names its data segment by that row. The root's code names the paragraph; where two rows begin in the same one, what the file reads and writes there says which is its own. A row that no code names is a file with no function, of the root or overlaid, and the table's rows for the code say how many there are of each and between which others. So each file's data has its two ends, the link order of all files is known with or without strings, and a file with no function is copied as a file of its own (`nocode.tsv`: `E....` of the root, `H....` overlaid). One thing is in no EXE: which of two such files, one of the root and one overlaid, was linked first when they lie beside each other. The stage takes one order, and says so in `overlays.tsv` and with the link; the EXE is the same with the other. What would make it wrong is a table with rows that TLINK 3.01 does not write; when the rows do not fit the files, none is used, and the strings decide as in the other models.

Two files taken for one, as in large where nothing calls the second, do not link in huge, since each has its own segment.

Not seen: a `near` pointer kept in the data that only an index reaches stays a number, with the right bytes. An index beyond the file's own data (`own[n + 60]`) could be one into a near array of another file: it stays this file's, unless some code names that place.

## Limits

Small, medium, compact, large and huge models. Tiny is not handled, and the stage says so.

Far variables (`char far x[100]`, any model) are found by the relocated segment loaded in ES. Their initial values are not in the objects: they are externals.

The code segment's own data is found by the step `assembler` and not before: in a file of the compiler's there are only switch tables. The memory model is read from the EXE: it begins with the start-up module, and each model has its own (`model`); what the configuration says is not followed against it. Medium is far code as in large over near data as in small, and is handled as they are. Without the rule `huge` that model is seen, and the stage stops and says so. Overlays (`/o`): an EXE with the linker's `FBOV` block behind its image has code that is not in the image, a stub in its place for each overlaid file, and the overlay manager among its own code (`overlays`; what the block holds is in profiles/borland-tc101/linker.md). The root is read as a program without overlays is: the manager's modules are found as library, in OVERLAY.LIB, and a far call to a stub's entry is a call to a function of another file. The overlaid files are read as well (`overlaid`, tools/ovlflat.py): the stage works on the EXE laid out with the overlays' code inside the image, each at a paragraph of its own behind the root's code, in front of the segments of the overlay manager and of the emulator, and in the order of the stubs, with everything behind moved up. There a word that names a segment by its place in the table of segments is the paragraph, with a relocation; the far address of a stub's entry, in a call, in data or as the two constants of instructions, is the function's (`ovlflat.pair`: the compiler has it as two words and does the same to both, so the offset is in the instruction that writes, compares, loads or pushes the other half); and the near call with `push cs` that the linker writes for a far call inside one overlay is the far call again. So an overlaid file is a file like the others, and the manager's own table keeps its stubs. A function with an entry in the stub is public and one with none is static, and the entries are numbered from the last public of the object. The compiler lists a file's publics by their names, which the EXE does not have: an overlaid file's object from its C gets its publics, for the link, in the order of the stub's entries, and none for a function with no entry (`stuborder`), and the stage says for which files and how many publics were left out. An overlaid file was compiled with `-Yo`, and for the link its C is too (`overlayopt`): the compiler marks the object and a function's offset, and without that the linker does not take the address of the file's own function through the stub. The object is taken only when its bytes are those that were judged. The object the decompiler reads names every function of the file, static or not. The link is made with `/o` for the overlaid files and compared twice: laid out in the same way, part by part, and as the whole EXE, block included. The block has the day of the link behind the table of segments: when only it differs, that is said and the link counts as equal. Where it lies, `overlays.tsv` says. The order of the root's and the overlaid files in the link is not in the code, since the overlays' lies apart, but it is in the data: the linker lays every file's `_DATA` in the one order of the link. A string is its file's own, so a file with strings that no other file points to has a stretch of `_DATA`, and an overlaid file whose stretch lies before a root file's was linked before it: the stage reads the program a second time with that overlay's code in front of that file's (`interleaved`, `exeobj.linked_before`), and the files, their data and the link then follow the order of the link. An overlaid file with data and no string of its own goes where the variables lie that only it uses, if they lie apart from those of the files around (`ownvars`). That is likely and not sure, since a file beside it could define them, and `overlays.tsv` says so. Any other with no string goes with the overlay before it; `overlays.tsv` and the link say that nothing shows its place, and of a limit of the data where it could lie, `data.tsv` calls `likely` and not `shown` which file begins there, and which ends. The same goes for a file of the root with no such string (one that only has a table of strings, which its data point to and no code): the order of the root's files is known, but not whether it was linked before or behind an overlaid file beside it, and the EXE is the same with the table in the one or in the other. It goes for a file with no code too, of the root or overlaid, which can have data (`mute`). Two things leave `shown` where it is: the pool that ends at the limit, or the string that begins there, is the file's own; and as many files begin between two strings of known files as there are files that can, which also gives the overlays their place among them. When the stretches cross, the overlays stay behind the root's code and a file's `_DATA` can be given to another; and a char array of the root that only an overlaid file names is taken for a string of the overlay's, since another source gives the same EXE. A file of the root with no code has a row in the linker's table of segments all the same, and the link gets an empty segment there; an overlaid file with no code has a stub with no entry, and the link gets one too. The table also has the exact end of the far variables and of the stack. In a model with near data the linker puts the start-up module's `_DATA` right behind the last stub and not at a paragraph: DGROUP begins before it, and C0's own references say where. A function declared `near` in a file compiled with `-Y` or `-Yo` has `inc bp` before its frame and `dec bp` behind it (codegen/frame.c): it begins at that byte when its return has the other (`marked`, `farcode.find_marks`), overlaid or not, and its file is then compiled with `-Y`. A near function's parameters begin two bytes lower than a far one's, with or without `-Y` (`nearargs`). Without `overlaid` the overlaid files are not read, their data in DGROUP has no file, and no link is made or claimed: each file of the root is compared with its own bytes. Not linked equal: a program that uses the library's `__SignalPtr` and nothing of `signal`. Whatever the decompiler cannot do is reported with its reason.
