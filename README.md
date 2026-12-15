# Shiki

On-device crash autopsy for Android. Reads Breakpad/Crashpad MiniDump (`.dmp`), ARM64.
Sees the exact point where the game died.

## Install (Termux)

    pip install -e .
    pip install capstone   # optional, better disasm

## Use

    shiki crash.dmp              # report
    shiki crash.dmp -t           # all threads
    shiki crash.dmp -m           # list modules
    shiki crash.dmp -j           # JSON
    shiki crash.dmp -s libminecraftpe.so=syms.txt

`syms.txt` lines: `<hex offset> <name>`

## Output

- signal, si_code (SEGV_ACCERR = W^X / mprotect problem)
- registers, crash module + offset + build-id
- disasm around PC, fault analysis (NULL deref, bad indirect branch)
- frame-pointer backtrace (offsets are call sites, `ret-4`)

## License

MIT
