#include "rawps4/loader/PlatformMemory.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace rawps4::platform {

size_t pageSize() {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwPageSize;
}

void* allocate(void* preferred, size_t size) {
    // With a non-null address VirtualAlloc fails instead of moving the block.
    return VirtualAlloc(preferred, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

bool protect(void* addr, size_t size, Prot prot) {
    DWORD flags = PAGE_NOACCESS;
    switch (prot) {
        case Prot::None: flags = PAGE_NOACCESS; break;
        case Prot::R:    flags = PAGE_READONLY; break;
        case Prot::RW:   flags = PAGE_READWRITE; break;
        case Prot::RX:   flags = PAGE_EXECUTE_READ; break;
        case Prot::RWX:  flags = PAGE_EXECUTE_READWRITE; break;
    }
    DWORD old = 0;
    return VirtualProtect(addr, size, flags, &old) != 0;
}

void release(void* addr, size_t /*size*/) {
    VirtualFree(addr, 0, MEM_RELEASE);  // size must be 0 with MEM_RELEASE
}

} // namespace rawps4::platform
