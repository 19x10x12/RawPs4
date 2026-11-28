#pragma once
// Maps the PT_LOAD segments of a decrypted PS4 ELF into this process and applies
// the relocations that do not need imported functions. It does NOT run any code.

#include "rawps4/elf/ElfFile.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

namespace rawps4::loader {

struct UnresolvedReloc {
    uint64_t    vaddr = 0;     // guest virtual address of the slot
    uint32_t    type = 0;      // relocation type (x86-64)
    std::string symbol;        // NID string, empty if none
};

struct SegmentInfo {
    uint64_t vaddr = 0;
    uint64_t memsz = 0;
    uint32_t flags = 0;
};

class MappedImage {
public:
    MappedImage() = default;
    ~MappedImage();
    MappedImage(const MappedImage&) = delete;
    MappedImage& operator=(const MappedImage&) = delete;
    MappedImage(MappedImage&& o) noexcept;
    MappedImage& operator=(MappedImage&& o) noexcept;

    // Throws std::runtime_error on failure.
    static MappedImage map(const elf::ElfFile& elf);

    uint8_t* regionBase() const { return base_; }
    size_t   regionSize() const { return size_; }
    // host address = guest address + bias
    int64_t  bias() const { return bias_; }
    uint64_t entryHostAddress() const { return entryGuest_ + static_cast<uint64_t>(bias_); }

    // Host pointer for a guest address, or nullptr if [guest, guest+len) is outside the image.
    uint8_t* hostAddress(uint64_t guest, uint64_t len = 1) const {
        const uint64_t host = guest + static_cast<uint64_t>(bias_);
        const uint64_t b = reinterpret_cast<uint64_t>(base_);
        if (!base_ || host < b || host + len < host || host + len > b + size_) return nullptr;
        return reinterpret_cast<uint8_t*>(host);
    }

    const std::vector<SegmentInfo>& segments() const { return segments_; }
    size_t relativeApplied() const { return relativeApplied_; }
    const std::vector<UnresolvedReloc>& unresolved() const { return unresolved_; }

    void printReport(std::ostream& os, size_t maxUnresolved = 20) const;

private:
    void reset();

    uint8_t* base_ = nullptr;
    size_t   size_ = 0;
    int64_t  bias_ = 0;
    uint64_t entryGuest_ = 0;
    std::vector<SegmentInfo> segments_;
    size_t relativeApplied_ = 0;
    std::vector<UnresolvedReloc> unresolved_;
};

} // namespace rawps4::loader
