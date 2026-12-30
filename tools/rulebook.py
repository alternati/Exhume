"""Names for what the stage exe2c infers or limits without a name of its own, so that each can be measured
(tools/sieve.py). With all of them on, and the numbers as they are here, the stage gives what it gave before.

MORE: rules, which `--without` turns off like those of exeobj.RULES. None of them was named by the stage's author.
N: numbers of the code: how many compiles a trial may take, how far a search goes, how many witnesses are enough.
`sieve.py --set NAME=VALUE` changes them. A number that only guards against no end (ROUNDS) is here too."""

MORE = {
    # libplace.py: the library's parts
    'short': 'a module too short or too alike to search for is the one row of modules that fills the gap between two known ones',
    'sits': 'of two rows that fill a gap, the one whose modules are in the library\'s order',
    'dataonly': 'a module that has only data is where its bytes are, once, or where it alone fills a gap',
    'looseobj': 'WILDARGS.OBJ was linked, by its row in the start-up\'s table',
    'otherlibs': 'modules of GRAPHICS.LIB and the old streams are looked for',
    # exeobj.py: the library's data
    'gload': 'a module with only data that ends where the library\'s data begin is the first of them',
    'ownfpu': 'most 8087 instructions with no emulator interrupt: linked with FP87.LIB',
    # the functions
    'switchcalls': 'what the cases of a switch call is a function: the search follows the compiler\'s table (compiled.cases)',
    'labels': 'a start with no frame that the function before it runs or jumps into is a label of that one',
    'within': 'an entry\'s bytes inside a module of the library, or inside an instruction or a table of the function before them, begin nothing',
    'exitcode': 'the exit code behind a function that never comes to it is the function\'s (compiled.behind_exit)',
    'uncalled': 'what lies behind a function of the compiler\'s, or between the start-up\'s code and the first one, is a function too, with a frame before it or not',
    'frameless': 'a function with no frame is the compiler\'s unless its own code does what the compiler never writes (compiled.py)',
    # addresses
    'checked': 'the word compared with SP in a function\'s first instructions is __brklvl or __stklen',
    'wide': 'a constant or displacement written as a word though it fits in a byte is an address',
    'fardx': 'where data is far, a word displacement of a DS operand is an array\'s address',
    'withds': 'a constant that goes with DS is an address',
    'copies': 'what SCOPY@ copies from is the values of a local array or structure',
    'logic': 'an operand of AND, OR, XOR, TEST, IMUL, ADC or SBB is a number',
    'indexed': 'the displacement of an index whose base nothing shows is taken for an address',
    'begins': 'a constant loaded or pushed that equals the start of a text or of a variable is its address',
    'nextstring': 'a constant nothing tells about, equal to the end of a string where a text begins, is the next string',
    # typeflow.py
    'elements': 'the words after a place an index reaches are of its type',
    'signedcmp': 'the operands of a signed comparison are numbers',
    'formats': 'the arguments of printf and scanf are what the format says',
    'compared': 'two values compared are of one type',
    'sums': 'of a sum that is a pointer one part is a pointer and the other a number',
    'calltable': 'a call through an array of the data calls the functions the array has',
    'certain': 'a number seen as a number elsewhere, or inside a text, is no doubt',
    # strings, constants, data
    'ordered': 'strings come in the order of the functions that use them; a text out of it is a variable',
    'oneuser': 'a text that several functions use is a variable',
    'alltext': 'a text followed by what is no text, up to the next thing, is a variable',
    'smallest': 'a floating constant is never 0 or 1, nor eight bytes that four could hold',
    # switches
    'signN': '-N, by the stack check at a function\'s start: what it calls is the library\'s routine for it',
    'signk': '-k-, by a function that sets up no frame, not even after it saves registers; no -k-, by a frame that nothing uses where the function is called by name with no arguments',
    'signG': '-G, by how the arguments of a call are dropped; no -G, by a `switch` of ints that searches a table, and by ENTER',
    'sign1': '-1 of each file, by the instructions of the 80186 that the compiler writes; no -1, by `mov sp,bp` where LEAVE would be',
    'signY': '-Y, by the frame of a near function, or in an overlaid file; no -Y, by CS where a file\'s code takes the segment of its own, a far function without a frame, or ENTER',
    'signO': 'no -O, by a jump to the next instruction or code nothing reaches, but for the exit code and a jump the source could write itself',
    'lines': 'line numbers (-y, or -v) of a file under -O, which keep some equal ends of code from being joined: by a function that is found with them and not without, tried where its code has two such ends apart, or by ends that nothing else explains (joins.py)',
    'leaning': 'a function exact under no setting in the trial, whose score alone is between two settings of its file, is tried under both with every compile (exe2c.leaning)',
    'trials': '-G and -O, by the setting under which the decompiler finds a function',
    # file limits
    'othercode': 'code of another kind between two functions is between two files',
    'switchcut': 'two functions that show different -N, -k- or -G are of two files',
    'crossing': 'between equal ways to cut, the one that parts the fewest variables\' users',
    'common': 'what lies in DGROUP between the library\'s last _BSS and _BSSEND, and in paragraphs of its own between DGROUP and the stack, is common variables (a class\'s static members): the linker places them, no file has them',
    'model': 'the memory model is that of the start-up module the EXE begins with (C0T, C0S, C0C, C0M, C0L, C0H), whatever the configuration says (exeobj.seen_model)',
    'overlays': 'an EXE with the linker\'s FBOV block behind its image has overlays: code that is not in the image, and stubs in its place. The root is read as a program without them: the manager\'s modules are library (OVERLAY.LIB), a call to a stub\'s entry is a call to another file\'s function, and no link is claimed; with near data the start-up module\'s _DATA lies right behind the last stub and not at DGROUP\'s start, and its own references say where (exeobj.overlays, exeobj.regions)',
    'overlaid': 'the overlaid files are read too: their code is taken from the block into the image as segments of code behind the root\'s, a reference by the table of segments or to a stub\'s entry is turned into the far address it stands for, a row of the table for a segment of code with no byte is a file of the link with none, and the link is made with /o and compared with the whole EXE (ovlflat.flat)',
    'interleaved': 'the linker lays the _DATA of the root\'s and the overlaid files in the one order of the link, and the overlays\' code apart: an overlaid file whose own strings lie before those of a root file was linked before it, and its code is read in front of that file\'s (exeobj.linked_before). A file of the root with no such string is placed only when the number of files that begin there leaves one order (exeobj.mute)',
    'stuborder': 'the compiler lists a file\'s publics by their names and the linker numbers a stub\'s entries from the last one listed: an overlaid file\'s object from C, whose names are not the EXE\'s, gets its publics in the order of the stub\'s entries for the link, and no public for a function that has no entry (it was static) (relink.stub_order)',
    'overlayopt': 'an overlaid file was compiled with -Yo, which the linker needs (a comment and the location of a function\'s offset, in the object): for the link its C is compiled with it, and that object is taken when its bytes are those judged (exe2c.overlaid)',
    'huge': 'in the huge model a file\'s data is a segment of its own that each of its functions loads into DS at its entry: the paragraph there says which, and what another file or the library defines is reached by a segment and an offset, each a fixup to its name (hugedata.py)',
    'filerows': 'huge with overlays: the table of segments that the linker writes for the overlay manager has a row for each file\'s data, in the order of the link, also for a file with no code or no data: with the segment a file\'s functions load into DS and what they read through it, each row is a file\'s. It says where each file\'s data begins and ends, and between which of the root\'s files an overlaid one was linked (hugedata.link_order)',
    'handmade': 'medium, large, huge: a paragraph that the EXE relocates below the program\'s last code is a segment of code, called or not, and what no function of the compiler\'s takes of a segment is hand-written: the link gets it, in its own segment (handcode.py)',
    'marked': 'with -Y (or -Yo) the compiler writes `inc bp` in front of the frame of a function declared near, and `dec bp` behind it, before its return (codegen/frame.c, overlay_marker): such a function begins at that byte, and its file was compiled with -Y; a near function with a frame and without the mark is of a file that was not (farcode.find_marks)',
    'nearargs': 'a function declared near in a model with far code returns near, and its parameters begin at bp+4, not at bp+6: what a call pushes goes to the parameter that is two bytes lower (farcode.args_of)',
    'nearextern': 'in huge, a variable of another file that is declared near is reached through DS, which has this file\'s segment, at the offset it has in the other\'s: an offset behind the file\'s own data is of the file that has a variable beginning there (hugedata.near_others)',
    'below': 'an array that a function reaches by its segment with an index is defined below that function: the compiler takes an `extern` in front of the definition for that only up to it. And above the first function that goes into it by DS (hugedata.below)',
    'ownvars': 'an overlaid file with data and no string was linked where the variables lie that only it uses, when they lie apart from those of the files around (exeobj.beside)',
    'oneway': 'a value of four bytes has both its words reached by one segment register: a word through ES beside one through DS is another variable (exeobj.pairs)',
    'fourbytes': 'a value of four bytes that is copied to a far place: its high word is loaded, then its low one, into registers other than DX:AX, and ES is set once for the two that are stored. For two variables the compiler sets it for each (exeobj.fourbytes)',
    'farnear': 'a variable of DGROUP can be reached by its segment too, as a static member of a class is in compact and large: DGROUP\'s paragraph loaded into ES, or beside an offset, makes the offset an address, and the segment a fixup to its name (hugedata.py, through_segments)',
    'paragraph': 'the zeros between the last file\'s pool and a library\'s _DATA that begins at a paragraph (the emulator\'s) are the linker\'s',
    # the C (exe2c.py)
    'fill': 'between a function\'s initial values and its strings lies data of the rest of the file',
    'pieces': 'a place inside a char array that is where a string begins is the string',
    'numerals': 'a place the decompiler names data_N that holds a floating constant is written as the number',
    # the link (relink.py, linkparts.py)
    'restyle': 'an EXE equal but for its header was packed: its header is laid out as the original\'s',
    'slashi': 'an image as long as its uninitialised data was linked with /i',
    'filesbefore': 'large: where the assembler\'s code of _TEXT was linked among the files, by the order of the relocations',
}

N = {
    # exe2c.py: compiles
    'trial': 20,                 # that a trial of switches may take ([exe2c] switches_budget wins, and switches_budget_of for one function)
    'budget': 400,               # that a function may take ([exe2c] budget wins)
    # seconds of the processor's time ([exe2c] limit, trial_limit and file_limit win; 0: no limit). Of 39 programs, 3,803 functions and 14,164 trials
    # measured with the compiles above, the longest took 126 and 54, the longest exact one 93, and the longest of 458 whole files 25
    'limit': 600, 'trial_limit': 150, 'file_limit': 600,
    # exeobj.miss, modules: the price of a function against its file, in cuts
    'w_seen': 1.0, 'w_proof': 1.5, 'w_firm': 2.5, 'w_near': 0.5, 'w_cut': 1.0, 'w_cross': 0.01, 'w_lean': 0.01,
    # exeobj.py: how far it looks, in instructions
    'track': 24, 'argument': 59, 'made': 15, 'after_call': 4, 'copied': 3, 'ds_after': 5, 'stack_check': 12,
    # texts
    'text_long': 4, 'text_share': 0.75, 'text_begins': 2, 'short_text': 2,
    # witnesses
    'low': 0x100, 'lonely_times': 2, 'lonely_near': 8, 'side_by_side': 3, 'chain_words': 32, 'chain_bytes': 64, 'early_steps': 8, 'fourbytes_within': 8,
    'fpu_share': 2,
    # typeflow.py; the first three are its own DEEP, ROUNDS and MANY, which sieve.py sets
    'deep': 7, 'rounds': 40, 'many': 100000, 'settles': 6,
    # libplace.py, farcode.py
    'search_bytes': 10, 'data_bytes': 8, 'gap_bytes': 256, 'gap_rows': 8, 'emulator_bytes': 200,
    # filedata.py: the price of a thing in a file that does not use it, and of a limit not where one is seen
    'd_var': 1, 'd_pool': 50, 'd_reloc': 400, 'd_begins': 200,
}
# numbers and rules that typeflow.py reads: with the same input and the same of these it gives the same
FLOW = ('elements', 'signedcmp', 'formats', 'compared', 'sums', 'calltable', 'deep', 'rounds', 'many', 'settles', 'nearargs')
