# CI from encrypted packages

This branch has only the workflow that runs Exhume's program list (`tools/sieve.py programs`, docs/exe2c.md on
`agentless-decompilation`) on GitHub's runners. The pattern is that of docs/ci-bundle.md.

- The compiler, the programs and the tree to test come from a private repository, encrypted with
  [age](https://age-encryption.org). Nothing of them is here, in a log or in a cache.
- The log has counts and exit codes only. The results are an artifact encrypted for the owner, whose key is not on GitHub.
- The key that opens the packages is only in the step that opens them. The last step deletes what was opened.
- A run starts when `round.txt` changes on this branch, and in no other way.
