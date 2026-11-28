#pragma once
// Thin OS abstraction for the few memory operations the loader needs.
// Implementations: PlatformMemory_win.cpp (Windows), PlatformMemory_posix.cpp (Linux/macOS).

#include <cstddef>

namespace rawps4::platform {

enum class Prot { None, R, RW, RX, RWX };

// Host page size (4 KiB on x86-64 Windows/Linux, 16 KiB on Apple silicon).
size_t pageSize();

// Reserve and commit `size` bytes, zero filled and read/write.
// If `preferred` is not null the block must be placed exactly there, otherwise
// nullptr is returned. Returns nullptr on failure.
void* allocate(void* preferred, size_t size);

bool protect(void* addr, size_t size, Prot prot);

// `size` must be the size passed to allocate().
void release(void* addr, size_t size);

} // namespace rawps4::platform
