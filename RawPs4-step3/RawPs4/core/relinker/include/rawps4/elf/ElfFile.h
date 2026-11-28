#pragma once
// Read-only parser for decrypted PS4 ELF files (ET_SCE_EXEC / DYNEXEC / DYNAMIC).
// It never decrypts anything: SELF containers are rejected.

#include "rawps4/elf/ElfTypes.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <string>
#include <vector>

namespace rawps4::elf {

// An entry of DT_SCE_NEEDED_MODULE / IMPORT_LIB / EXPORT_LIB / MODULE_INFO.
struct SceNameEntry {
    uint16_t    id = 0;     // module / library id (upper 16 bits of the value)
    std::string name;       // resolved from the SCE string table
    uint64_t    rawValue = 0;
};

struct DynamicEntry {
    int64_t  tag = 0;
    uint64_t value = 0;
};

class ElfFile {
public:
    // Throws std::runtime_error with a readable message on any problem.
    static ElfFile load(const std::filesystem::path& path);

    const Elf64Header& header() const { return header_; }
    const std::vector<Elf64ProgramHeader>& programHeaders() const { return phdrs_; }
    const std::vector<DynamicEntry>& dynamicEntries() const { return dynamic_; }

    const std::vector<SceNameEntry>& neededModules() const { return neededModules_; }
    const std::vector<SceNameEntry>& importLibraries() const { return importLibs_; }
    const std::vector<SceNameEntry>& exportLibraries() const { return exportLibs_; }
    const std::vector<SceNameEntry>& moduleInfo() const { return moduleInfo_; }

    // Symbol names (NID strings) of undefined symbols = imports (heuristic).
    const std::vector<std::string>& importedSymbols() const { return importedSymbols_; }
    size_t exportedSymbolCount() const { return exportedSymbolCount_; }
    size_t totalSymbolCount() const { return totalSymbolCount_; }

    size_t relaCount() const { return relaCount_; }
    size_t pltRelaCount() const { return pltRelaCount_; }

    bool hasDynlibData() const { return hasDynlibData_; }

    // Raw file bytes (needed by the loader to copy segments).
    const std::vector<uint8_t>& raw() const { return data_; }

    // Relocation tables (DT_SCE_RELA and DT_SCE_JMPREL).
    std::vector<Elf64Rela> relocations() const { return readRela(relaOff_, relaSize_); }
    std::vector<Elf64Rela> pltRelocations() const { return readRela(pltOff_, pltSize_); }

    // Name (NID string) of symbol `index` in the SCE symbol table.
    std::string symbolName(uint32_t index) const;

    // Human readable dump used by `--inspect`.
    void printReport(std::ostream& os, size_t maxSymbols = 20) const;

    static const char* typeName(uint16_t eType);
    static const char* phdrTypeName(uint32_t pType);
    static const char* dynTagName(int64_t tag);

private:
    ElfFile() = default;

    template <typename T>
    T readAt(uint64_t offset) const;
    bool inFile(uint64_t offset, uint64_t size) const;
    std::string stringAt(uint64_t fileOffset, uint64_t limitEnd) const;

    std::vector<Elf64Rela> readRela(uint64_t dynlibRelOffset, uint64_t size) const;

    void parseHeaders();
    void parseDynamic();
    void parseSceTables();

    std::vector<uint8_t> data_;
    Elf64Header header_{};
    std::vector<Elf64ProgramHeader> phdrs_;
    std::vector<DynamicEntry> dynamic_;

    std::vector<SceNameEntry> neededModules_, importLibs_, exportLibs_, moduleInfo_;
    std::vector<std::string> importedSymbols_;
    size_t exportedSymbolCount_ = 0;
    size_t totalSymbolCount_ = 0;
    size_t relaCount_ = 0;
    size_t pltRelaCount_ = 0;

    uint64_t relaOff_ = 0, relaSize_ = 0;  // offsets inside PT_SCE_DYNLIBDATA
    uint64_t pltOff_ = 0, pltSize_ = 0;
    uint64_t symOff_ = 0, symSize_ = 0;
    uint64_t strOff_ = 0, strSize_ = 0;

    bool hasDynlibData_ = false;
    uint64_t dynlibOffset_ = 0;  // file offset of PT_SCE_DYNLIBDATA
    uint64_t dynlibSize_ = 0;
};

} // namespace rawps4::elf
