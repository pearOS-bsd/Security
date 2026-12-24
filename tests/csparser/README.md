# csparser.bundle tests

- `cspdiff.cpp`: the harness. `plugin` mode calls every entry of a bundle's `findAntlrPlugin` table; `api` mode calls `SecRequirementCreateWithString`, `CopyData`, `CopyString`.
- `gen-corpus.py` writes `corpus.txt` (1690 strings: every rule of the grammar, its errors, random and damaged strings, fixed seed).
- `run.sh OUR.bundle` (on a Mac): Apple's bundle and ours must give the same bytes and the same error strings.
- `evidence/api-mac-26.7.2.txt`: the `api` output of macOS 26.7.2. On pearOS with our bundle the same program prints the same file.
- `grammar.sh`: the generated parser in `upstream/` matches `requirements.grammar`.

On pearOS: build `cspdiff` with the Mac's clang (`run.sh` leaves it in its output folder), copy it over with `corpus.txt`, write the small certificate file that `run.sh` writes to `/tmp/cspcert`, run `cspdiff api corpus.txt` and compare with the evidence file.

Measured 2026-12-24 (macOS 26.7.2, pearOS lab VM): plugin mode 11830 lines, pearOS with our bundle = Mac with Apple's; api mode 5210 lines, identical.
