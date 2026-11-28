# RawPs4

Experimental tool that aims to convert decrypted PS4 executables into native
Windows programs (later Linux and macOS). No virtual console: the game's x86-64
code runs directly on the host CPU, and the system libraries and GPU layer are
reimplemented.

**Status: very early.** Inspector and memory mapper exist. Nothing runs yet.

## Build

```
cmake -S . -B build
cmake --build build
```

The executable is `build\core\relinker\rawps4-relinker.exe` with Ninja/MinGW,
or `build\core\relinker\Release\rawps4-relinker.exe` with Visual Studio.

## Use

```
rawps4-relinker --inspect decrypted.elf    # dump headers, modules, imports
rawps4-relinker --map decrypted.elf        # map segments, apply relocations, run nothing
```

Test without any game files:

```
python tools\make_test_elf.py synthetic_ps4.elf
rawps4-relinker --map synthetic_ps4.elf
```

## Layout

- `core/relinker`: ELF parser (`rawps4/elf`) and the command line tool
- `core/loader`: segment mapper, relocations, per-OS memory code
- `docs/ARCHITECTURE.md`: plan and roadmap

## Disclaimer

RawPs4 does not include, distribute or require games, firmware, keys or
proprietary libraries, and does not decrypt anything. Users are responsible for
obtaining and using binaries legally. This project is independent and not
affiliated with Sony Interactive Entertainment. "PlayStation" and "PS4" are
trademarks of Sony Interactive Entertainment Inc.
