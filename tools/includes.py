"""The compiler's headers as `#include <...>` finds them, for tools/exe2c.py.

A toolchain directory can hold them loose, all beside TCC.EXE. The C a decompiler writes names them as the
installed compiler has them: `<stdio.h>` in INCLUDE, `<sys/stat.h>` in SYS below it. root() gives a directory
that has them so: the toolchain's own, or one made of copies. They are never part of what is committed."""
import glob, os, shutil

SYS = ('STAT.H', 'TIMEB.H', 'TYPES.H')                        # those Turbo C++ 1.01 installs in INCLUDE/SYS
FLAG = '-IC:\\INCLUDE'


def installed(home):
    """does the toolchain have an INCLUDE with its SYS already?"""
    d = os.path.join(home, 'INCLUDE'); return os.path.isdir(d) and any(os.path.isdir(os.path.join(d, x)) for x in os.listdir(d) if x.upper() == 'SYS')


def root(home, made):
    """the directory that stands for the installed compiler's; `made` is where one is made if there is none"""
    if installed(home): return home
    inc = os.path.join(made, 'INCLUDE'); shutil.rmtree(made, ignore_errors=True); os.makedirs(os.path.join(inc, 'SYS'))
    for d in (home, os.path.join(home, 'INCLUDE')):
        for f in sorted(glob.glob(os.path.join(d, '*.[Hh]'))):
            n = os.path.basename(f).upper(); shutil.copy2(f, os.path.join(inc, 'SYS', n) if n in SYS else os.path.join(inc, n))
    return made


def flags(text):
    """what a compile of this C needs besides the file's switches"""
    return [FLAG] if '#include <' in text else []
