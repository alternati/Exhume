# Bumpy's port: configuration for the fuzzer

Bumpy's native port builds against Exhume's runtime in place (docs/port.md); its C, its bindings and its translated assembly stay in the Bumpy project. This directory holds what tools/fuzzasm.py takes as Bumpy's configuration; the rest is in ../exhume.toml (`[port]`, `[replay]`, `[fuzz]`). Bumpy's names, offsets and constants are here as configuration; none of its code or data is.

- `fuzz_targets.py` and `parts/`: the routines compared, each with the inputs it is given and what is compared after it.
- `fuzzhost-bumpy.c`: fuzzhost.c's Bumpy side (the memory regions, the call kinds, what is put back before each case).

There is no `asm2c_spec.py` here, unlike in examples/uw2/port. tools/asm2c.py translated most of Bumpy's assembly for the port at first; each module was then written again as readable C, compared with the original's routine by these targets, and its translation removed. The spec that is left in the Bumpy project translates no module, and holds a few hand-written overrides for instructions of the game's.

To run it, after `tools/setup-libs.sh` has built SDL3 into the Bumpy project's `build/libs`: `examples/bumpy/prove.sh --fuzz`.
