#include "rawps4/loader/ImageMapper.h"
#include "rawps4/loader/PlatformMemory.h"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <stdexcept>

namespace rawps4::loader {

namespace {

constexpr uint32_t PF_X = 1, PF_W = 2, PF_R = 4;

constexpr uint32_t R_X86_64_64 = 1;
constexpr uint32_t R_X86_64_GLOB_DAT = 6;
constexpr uint32_t R_X86_64_JUMP_SLOT = 7;
constexpr uint32_t R_X86_64_RELATIVE = 8;

std::string hex(uint64_t v) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::uppercase << v;
    return ss.str();
}

[[noreturn]] void fail(const std::string& m) { throw std::runtime_error(m); }

uint64_t alignDown(uint64_t v, uint64_t a) { return v & ~(a - 1); }
uint64_t alignUp(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

platform::Prot toProt(uint32_t flags) {
    const bool r = flags & PF_R, w = flags & PF_W, x = flags & PF_X;
    if (x && w) return platform::Prot::RWX;
    if (x) return platform::Prot::RX;
    if (w) return platform::Prot::RW;
    if (r) return platform::Prot::R;
    return platform::Prot::None;
}

} // namespace

MappedImage::~MappedImage() { reset(); }

void MappedImage::reset() {
    if (base_) platform::release(base_, size_);
    base_ = nullptr;
    size_ = 0;
}

MappedImage::MappedImage(MappedImage&& o) noexcept { *this = std::move(o); }

MappedImage& MappedImage::operator=(MappedImage&& o) noexcept {
    if (this != &o) {
        reset();
        base_ = o.base_;           o.base_ = nullptr;
        size_ = o.size_;           o.size_ = 0;
        bias_ = o.bias_;
        entryGuest_ = o.entryGuest_;
        segments_ = std::move(o.segments_);
        relativeApplied_ = o.relativeApplied_;
        unresolved_ = std::move(o.unresolved_);
    }
    return *this;
}

MappedImage MappedImage::map(const elf::ElfFile& elf) {
    const uint64_t page = platform::pageSize();
    const auto& raw = elf.raw();

    // 1. Extent of all PT_LOAD segments.
    uint64_t lo = UINT64_MAX, hi = 0;
    for (const auto& ph : elf.programHeaders()) {
        if (ph.type != elf::PT_LOAD || ph.memsz == 0) continue;
        if (ph.filesz > ph.memsz) fail("Segment has filesz > memsz");
        if (ph.vaddr + ph.memsz < ph.vaddr) fail("Segment address overflow");
        lo = std::min(lo, ph.vaddr);
        hi = std::max(hi, ph.vaddr + ph.memsz);
    }
    if (lo == UINT64_MAX) fail("ELF has no PT_LOAD segments");

    const uint64_t start = alignDown(lo, page);
    const uint64_t end = alignUp(hi, page);
    const uint64_t size = end - start;
    if (size > (1ull << 32)) fail("Image is unreasonably large: " + hex(size));

    // 2. Allocate. Executables keep their fixed address, libraries may move.
    const uint16_t type = elf.header().type;
    const bool fixed = type != elf::ET_SCE_DYNAMIC;
    void* want = fixed ? reinterpret_cast<void*>(static_cast<uintptr_t>(start)) : nullptr;
    void* mem = platform::allocate(want, static_cast<size_t>(size));
    if (!mem) {
        fail(fixed ? "Could not reserve the required address range " + hex(start) + " - " + hex(end)
                   : "Could not allocate memory for the image");
    }

    MappedImage img;
    img.base_ = static_cast<uint8_t*>(mem);
    img.size_ = static_cast<size_t>(size);
    img.bias_ = static_cast<int64_t>(reinterpret_cast<uintptr_t>(mem)) - static_cast<int64_t>(start);
    img.entryGuest_ = elf.header().entry;

    auto hostPtr = [&](uint64_t guest, uint64_t len) -> uint8_t* {
        if (guest < start || guest + len < guest || guest + len > end) return nullptr;
        return img.base_ + (guest - start);
    };

    // 3. Copy file data. The zero-filled allocation provides .bss.
    for (const auto& ph : elf.programHeaders()) {
        if (ph.type != elf::PT_LOAD || ph.memsz == 0) continue;
        if (ph.offset > raw.size() || ph.filesz > raw.size() - ph.offset) {
            fail("Segment data lies outside the file");
        }
        std::memcpy(hostPtr(ph.vaddr, ph.memsz), raw.data() + ph.offset, static_cast<size_t>(ph.filesz));
        img.segments_.push_back({ph.vaddr, ph.memsz, ph.flags});
    }

    // 4. Relocations that need no imports. Imports are only recorded for now.
    auto process = [&](const std::vector<elf::Elf64Rela>& list) {
        for (const auto& r : list) {
            const uint32_t rtype = static_cast<uint32_t>(r.info & 0xFFFFFFFFu);
            const uint32_t sym = static_cast<uint32_t>(r.info >> 32);
            uint8_t* slot = hostPtr(r.offset, 8);
            if (!slot) fail("Relocation target " + hex(r.offset) + " is outside the image");

            if (rtype == R_X86_64_RELATIVE) {
                const uint64_t value = static_cast<uint64_t>(r.addend + img.bias_);
                std::memcpy(slot, &value, 8);
                ++img.relativeApplied_;
            } else if (rtype == R_X86_64_64 || rtype == R_X86_64_GLOB_DAT ||
                       rtype == R_X86_64_JUMP_SLOT) {
                img.unresolved_.push_back({r.offset, rtype, sym ? elf.symbolName(sym) : std::string()});
            } else {
                fail("Unsupported relocation type " + std::to_string(rtype) + " at " + hex(r.offset));
            }
        }
    };
    process(elf.relocations());
    process(elf.pltRelocations());

    // 5. Final page protections.
    for (const auto& s : img.segments_) {
        const uint64_t a = alignDown(s.vaddr, page);
        const uint64_t b = alignUp(s.vaddr + s.memsz, page);
        if (!platform::protect(img.base_ + (a - start), static_cast<size_t>(b - a), toProt(s.flags))) {
            fail("Failed to set memory protection for segment at " + hex(s.vaddr));
        }
    }
    return img;
}

void MappedImage::printReport(std::ostream& os, size_t maxUnresolved) const {
    os << "== Mapped image ==\n";
    os << "host base      : " << hex(reinterpret_cast<uintptr_t>(base_)) << "\n";
    os << "region size    : " << hex(size_) << "\n";
    os << "bias           : " << (bias_ < 0 ? "-" : "") << hex(static_cast<uint64_t>(bias_ < 0 ? -bias_ : bias_)) << "\n";
    os << "entry (host)   : " << hex(entryHostAddress()) << "\n";
    for (const auto& s : segments_) {
        os << "segment " << hex(s.vaddr) << " memsz=" << hex(s.memsz) << " "
           << ((s.flags & PF_R) ? 'r' : '-') << ((s.flags & PF_W) ? 'w' : '-')
           << ((s.flags & PF_X) ? 'x' : '-') << "\n";
    }
    os << "RELATIVE applied: " << relativeApplied_ << "\n";
    os << "unresolved imports/symbols: " << unresolved_.size() << "\n";
    const size_t n = std::min(maxUnresolved, unresolved_.size());
    for (size_t i = 0; i < n; ++i) {
        os << "  slot " << hex(unresolved_[i].vaddr) << " type=" << unresolved_[i].type
           << " " << unresolved_[i].symbol << "\n";
    }
    if (unresolved_.size() > n) os << "  ... (" << unresolved_.size() - n << " more)\n";
}

} // namespace rawps4::loader
