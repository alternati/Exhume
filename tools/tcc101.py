"""Turbo C++ 1.01's compiler in-process: a ctypes binding of the tc101 port's library
(borland-reborn's tc101/port, `make shlib`; its include/tcc101.h is the C interface), and a
pool of its compile servers (`tcc101run --serve`).  The library's interface and the server
protocol are bcc20's (tools/bcc20.py), so this module is tools/bcc20.py with Turbo C++
1.01's names:

    import tcc101
    tcc = tcc101.Compiler()                     # TCC101_LIB: the shared library's path
    result = tcc.compile(["-c", "-mm", "-O", r"-IC:\\INCLUDE", "T.C"],
                         files={"T.C": source_bytes}, root="/path/to/TC101")
    result.status, result.console, result.outputs["T.OBJ"]

    with tcc101.Pool(workers=4, root="/path/to/TC101") as pool:
        results = pool.map([(["-c", "-mm", "A.C"], {"A.C": a}), ...])

Each call is one TCC command line run from memory to memory: the files given come from
memory, other files from root (standing for C:\\, where TCC also reads TURBOC.CFG), and every
file TCC writes comes back in result.outputs.  Compiles never share state.  explain=True also
returns the compiler's explanation of its choices (result.explain, one line per event).
Pool's snapshots (snapshot, resume_map, release) work as bcc20's: POSIX hosts.

TCC101_LIB names the shared library (default: borland-reborn's tc101/port/build, beside this
checkout of Exhume), TCC101_RUN the server program (default: beside the library),
TCC101_WORKERS the servers of a Pool (default: one fewer than the cores).  A compile that has
TCC run TASM (inline assembly, -B) runs it in the emu2 that TCC_DOS_RUNNER names.
"""
import os
from pathlib import Path

import bcc20
from bcc20 import Result  # noqa: F401  (the same result for both compilers)

NAME = "tcc101"
DOS_RUNNER = "TCC_DOS_RUNNER"


def default_library():
    if os.environ.get("TCC101_LIB"):
        return Path(os.environ["TCC101_LIB"])
    here = Path(__file__).resolve()
    for port in (here.parents[2] / "tc101" / "port" / "build",     # borland-reborn/exhume
                 here.parents[2] / "tcc101-port" / "build"):         # a checkout beside Exhume
        for name in ("libtcc101.dylib", "libtcc101.so", "libtcc101.dll"):
            if (port / name).exists():
                return port / name
    raise SystemExit("tcc101: set TCC101_LIB to the tc101 port's shared library (make shlib)")


def default_program():
    """the tc101 port's tcc101run: TCC101_RUN, else beside the shared library"""
    if os.environ.get("TCC101_RUN"):
        return Path(os.environ["TCC101_RUN"])
    for name in ("tcc101run", "tcc101run.exe"):
        p = default_library().parent / name
        if p.exists():
            return p
    raise SystemExit("tcc101: set TCC101_RUN to the tc101 port's tcc101run (make lib)")


def default_workers():
    """how many compiles at once: TCC101_WORKERS, else one fewer than the cores (at least 1)"""
    if os.environ.get("TCC101_WORKERS"):
        return max(1, int(os.environ["TCC101_WORKERS"]))
    return max(1, (os.cpu_count() or 2) - 1)


class Compiler(bcc20.Compiler):
    prefix = NAME

    def __init__(self, library=None):
        super().__init__(library or default_library())


class Pool(bcc20.Pool):
    """bcc20.Pool on tcc101run --serve processes (its docstring)"""
    name = NAME

    def __init__(self, workers=None, program=None, **kwargs):
        super().__init__(workers=workers or default_workers(), program=program or default_program(), **kwargs)
