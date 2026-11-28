#include "rawps4/loader/PlatformMemory.h"

#include <sys/mman.h>
#include <unistd.h>

namespace rawps4::platform {

size_t pageSize() { return static_cast<size_t>(sysconf(_SC_PAGESIZE)); }

void* allocate(void* preferred, size_t size) {
    // Use the address only as a hint and verify the result: this is portable to
    // Linux and macOS and never replaces an existing mapping.
    void* p = mmap(preferred, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return nullptr;
    if (preferred && p != preferred) {
        munmap(p, size);
        return nullptr;
    }
    return p;
}

bool protect(void* addr, size_t size, Prot prot) {
    int flags = PROT_NONE;
    switch (prot) {
        case Prot::None: flags = PROT_NONE; break;
        case Prot::R:    flags = PROT_READ; break;
        case Prot::RW:   flags = PROT_READ | PROT_WRITE; break;
        case Prot::RX:   flags = PROT_READ | PROT_EXEC; break;
        case Prot::RWX:  flags = PROT_READ | PROT_WRITE | PROT_EXEC; break;
    }
    return mprotect(addr, size, flags) == 0;
}

void release(void* addr, size_t size) { munmap(addr, size); }

} // namespace rawps4::platform
