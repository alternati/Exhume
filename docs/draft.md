# C drafts without an agent (Turbo C++ 1.01)

`tools/cdraft.py` writes a first C source for every function the compiler made in a small or compact model program, compiles it, and counts as a match only what `match.py` and `verify.py` both accept. No model is called and the same inputs give the same files.

    python3 tools/cdraft.py --config exhume.toml            every step
    python3 tools/cdraft.py --config exhume.toml find draft judge

## What it needs

- `[binary] exe`, `listing` and `dgroup_para`. Of the listing only the procs named by address are used (`tools/listing.py`); a function IDA missed is found by its frame, and a label IDA made a proc is put back into its function.
- `[toolchain]` with the `borland-tc101` profile, its `home` with the `LIB` directory (the C library is recognised and left out), and `c_opts` with the memory model and the switches every file has. `-N`, `-k-` and `-Z` are found for each module.
- The tc101 port's library (`TCC101_LIB`, see docs/config.md, `native`), which scores the drafts, and a DOS for the judge.
- Not read: C sources, target tables, symbols.tsv.

`[draft]` in exhume.toml, all optional: `out` (`<build>/draft`), `permute_iterations` (20000), `permute_seconds` (120), `permute_jobs` (8), `permute_seed` (1). The iteration limit is what makes a permuter run repeat; the seconds are a safety stop, and the report counts the functions it stopped.

## How it drafts

`tools/clift.py` executes a function's blocks on symbolic registers in their original order. A store or an unused call is a statement, branches stay where they are, and every name is the address an instruction holds (`g_25AE` is DS:25AE). The rules that go beyond this are `clift.RULES`, described at the top of the file with what in the compiler each one rests on, and each can be left out (`--rules`) to measure it. A new rule stays only if it raises the number of matches and loses none.

A draft that scores 0 is not yet a match: the score ignores the bytes a fixup fills. `control` exchanges two globals in every matching source and fails if the judge accepts any of them.

## Limits

One code segment for all C files, so not the medium, large and huge models. Not read back: floating point, inline assembly, 32-bit negation, `sbb`-made booleans (`!x` as a value), pointer steps like `*d++ = *x++`, and in the small model an array indexed through two registers. File boundaries between adjoining files compiled alike cannot be seen; a module is a run of adjoining functions with the same switches. `tools/tests/test_clift.py` has a case for each rule.
