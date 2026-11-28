# Architecture (plan)

1. **core/relinker**: parse decrypted ELF -> resolve imports by NID -> emit PE (.exe).
   - `rawps4/elf`: parser (done, read-only).
   - next: module loader layout, relocation handling, PE writer.
2. **core/libs** (planned): reimplemented system libraries as DLLs
   (libkernel, libc, libSceVideoOut, libSceAudioOut, libScePad, ...).
3. **core/gpu** (planned): Gnm/PM4 command processing and GCN -> SPIR-V recompiler (Vulkan).

Known ABI issues to solve: System V vs Microsoft x64 calling convention (thunks),
FS-register TLS, 16 KB page assumptions, fixed load addresses.

Roadmap: inspect (done) -> map segments + RELATIVE relocs (done, step 2) -> resolve imports by NID -> reach `main()` with CPU-only homebrew
-> CPU-drawn framebuffer -> Gnm/GCN.
