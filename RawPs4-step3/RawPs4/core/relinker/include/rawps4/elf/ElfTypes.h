#pragma once
// Raw ELF64 structures and PS4 (SCE) specific constants.
//
// NOTE: the SCE constants below were written from memory of public
// reverse-engineering documentation (OpenOrbis, shadPS4, dynlib loaders).
// Verify them against a reference before relying on them.

#include <cstdint>

namespace rawps4::elf {

#pragma pack(push, 1)
struct Elf64Header {
    uint8_t  ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint32_t flags;
    uint16_t ehsize;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
};

struct Elf64ProgramHeader {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};

struct Elf64Dyn {
    int64_t  tag;
    uint64_t value;
};

struct Elf64Sym {
    uint32_t name;
    uint8_t  info;
    uint8_t  other;
    uint16_t shndx;
    uint64_t value;
    uint64_t size;
};

struct Elf64Rela {
    uint64_t offset;
    uint64_t info;
    int64_t  addend;
};
#pragma pack(pop)

static_assert(sizeof(Elf64Header) == 64);
static_assert(sizeof(Elf64ProgramHeader) == 56);
static_assert(sizeof(Elf64Dyn) == 16);
static_assert(sizeof(Elf64Sym) == 24);
static_assert(sizeof(Elf64Rela) == 24);

constexpr uint16_t EM_X86_64 = 62;

// e_type values used by the PS4
constexpr uint16_t ET_SCE_EXEC        = 0xFE00;
constexpr uint16_t ET_SCE_REPLAY_EXEC = 0xFE01;
constexpr uint16_t ET_SCE_RELEXEC     = 0xFE04;
constexpr uint16_t ET_SCE_STUBLIB     = 0xFE0C;
constexpr uint16_t ET_SCE_DYNEXEC     = 0xFE10;
constexpr uint16_t ET_SCE_DYNAMIC     = 0xFE18;

// Program header types
constexpr uint32_t PT_LOAD             = 1;
constexpr uint32_t PT_DYNAMIC          = 2;
constexpr uint32_t PT_INTERP           = 3;
constexpr uint32_t PT_TLS              = 7;
constexpr uint32_t PT_GNU_EH_FRAME     = 0x6474E550;
constexpr uint32_t PT_SCE_RELA         = 0x60000000;
constexpr uint32_t PT_SCE_DYNLIBDATA   = 0x61000000;
constexpr uint32_t PT_SCE_PROCPARAM    = 0x61000001;
constexpr uint32_t PT_SCE_MODULE_PARAM = 0x61000002;
constexpr uint32_t PT_SCE_RELRO        = 0x61000010;
constexpr uint32_t PT_SCE_COMMENT      = 0x6FFFFF00;
constexpr uint32_t PT_SCE_LIBVERSION   = 0x6FFFFF01;

// Dynamic tags (standard)
constexpr int64_t DT_NULL   = 0;
constexpr int64_t DT_NEEDED = 1;
constexpr int64_t DT_INIT   = 12;
constexpr int64_t DT_FINI   = 13;
constexpr int64_t DT_SONAME = 14;

// Dynamic tags (SCE). Table values are offsets into PT_SCE_DYNLIBDATA.
constexpr int64_t DT_SCE_IDTABENTSZ        = 0x61000005;
constexpr int64_t DT_SCE_FINGERPRINT       = 0x61000007;
constexpr int64_t DT_SCE_ORIGINAL_FILENAME = 0x61000009;
constexpr int64_t DT_SCE_MODULE_INFO       = 0x6100000D;
constexpr int64_t DT_SCE_NEEDED_MODULE     = 0x6100000F;
constexpr int64_t DT_SCE_MODULE_ATTR       = 0x61000011;
constexpr int64_t DT_SCE_EXPORT_LIB        = 0x61000013;
constexpr int64_t DT_SCE_IMPORT_LIB        = 0x61000015;
constexpr int64_t DT_SCE_EXPORT_LIB_ATTR   = 0x61000017;
constexpr int64_t DT_SCE_IMPORT_LIB_ATTR   = 0x61000019;
constexpr int64_t DT_SCE_HASH              = 0x61000025;
constexpr int64_t DT_SCE_PLTGOT            = 0x61000027;
constexpr int64_t DT_SCE_JMPREL            = 0x61000029;
constexpr int64_t DT_SCE_PLTREL            = 0x6100002B;
constexpr int64_t DT_SCE_PLTRELSZ          = 0x6100002D;
constexpr int64_t DT_SCE_RELA              = 0x6100002F;
constexpr int64_t DT_SCE_RELASZ            = 0x61000031;
constexpr int64_t DT_SCE_RELAENT           = 0x61000033;
constexpr int64_t DT_SCE_STRTAB            = 0x61000035;
constexpr int64_t DT_SCE_STRSIZE           = 0x61000037;
constexpr int64_t DT_SCE_SYMTAB            = 0x61000039;
constexpr int64_t DT_SCE_SYMTABSZ          = 0x6100003B;

// SELF container magic (bytes 4F 15 3D 1D, little endian as u32)
constexpr uint32_t SELF_MAGIC = 0x1D3D154F;

} // namespace rawps4::elf
