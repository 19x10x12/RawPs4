#include "rawps4/elf/ElfFile.h"

#include <cstring>
#include <fstream>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <stdexcept>

namespace rawps4::elf {

namespace {

std::string hex(uint64_t v, int width = 0) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::uppercase;
    if (width > 0) ss << std::setw(width) << std::setfill('0');
    ss << v;
    return ss.str();
}

[[noreturn]] void fail(const std::string& msg) { throw std::runtime_error(msg); }

} // namespace

bool ElfFile::inFile(uint64_t offset, uint64_t size) const {
    return offset <= data_.size() && size <= data_.size() - offset;
}

template <typename T>
T ElfFile::readAt(uint64_t offset) const {
    if (!inFile(offset, sizeof(T))) {
        fail("Read outside of file at offset " + hex(offset));
    }
    T value;
    std::memcpy(&value, data_.data() + offset, sizeof(T));
    return value;
}

std::string ElfFile::stringAt(uint64_t fileOffset, uint64_t limitEnd) const {
    if (fileOffset >= data_.size()) return "<out of range>";
    const uint64_t end = std::min<uint64_t>(limitEnd, data_.size());
    std::string s;
    for (uint64_t i = fileOffset; i < end; ++i) {
        const char c = static_cast<char>(data_[i]);
        if (c == '\0') return s;
        s.push_back(c);
        if (s.size() > 512) break;
    }
    return s;
}

ElfFile ElfFile::load(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) fail("Cannot open file: " + path.string());

    const std::streamsize size = in.tellg();
    if (size < static_cast<std::streamsize>(sizeof(Elf64Header))) {
        fail("File is too small to be an ELF file");
    }
    in.seekg(0);

    ElfFile f;
    f.data_.resize(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(f.data_.data()), size)) {
        fail("Failed to read file: " + path.string());
    }

    f.parseHeaders();
    f.parseDynamic();
    f.parseSceTables();
    return f;
}

void ElfFile::parseHeaders() {
    uint32_t first4 = 0;
    std::memcpy(&first4, data_.data(), 4);
    if (first4 == SELF_MAGIC) {
        fail("This is a SELF container. RawPs4 needs an already decrypted ELF "
             "and never decrypts anything itself.");
    }

    header_ = readAt<Elf64Header>(0);
    const auto& id = header_.ident;
    if (!(id[0] == 0x7F && id[1] == 'E' && id[2] == 'L' && id[3] == 'F')) {
        fail("Not an ELF file (bad magic)");
    }
    if (id[4] != 2) fail("Not a 64-bit ELF (EI_CLASS)");
    if (id[5] != 1) fail("Not little endian (EI_DATA)");
    if (header_.machine != EM_X86_64) fail("Not an x86-64 ELF (e_machine)");

    if (header_.phnum > 0) {
        if (header_.phentsize != sizeof(Elf64ProgramHeader)) {
            fail("Unexpected program header entry size " + std::to_string(header_.phentsize));
        }
        for (uint16_t i = 0; i < header_.phnum; ++i) {
            const uint64_t off = header_.phoff + static_cast<uint64_t>(i) * sizeof(Elf64ProgramHeader);
            phdrs_.push_back(readAt<Elf64ProgramHeader>(off));
        }
    }

    for (const auto& ph : phdrs_) {
        if (ph.type == PT_SCE_DYNLIBDATA) {
            if (!inFile(ph.offset, ph.filesz)) fail("PT_SCE_DYNLIBDATA lies outside the file");
            hasDynlibData_ = true;
            dynlibOffset_ = ph.offset;
            dynlibSize_ = ph.filesz;
        }
    }
}

void ElfFile::parseDynamic() {
    for (const auto& ph : phdrs_) {
        if (ph.type != PT_DYNAMIC) continue;
        if (!inFile(ph.offset, ph.filesz)) fail("PT_DYNAMIC lies outside the file");
        const uint64_t count = ph.filesz / sizeof(Elf64Dyn);
        for (uint64_t i = 0; i < count; ++i) {
            const auto d = readAt<Elf64Dyn>(ph.offset + i * sizeof(Elf64Dyn));
            if (d.tag == DT_NULL) break;
            dynamic_.push_back({d.tag, d.value});
        }
        return;
    }
}

void ElfFile::parseSceTables() {
    if (!hasDynlibData_) return;

    auto find = [&](int64_t tag, uint64_t& out) {
        for (const auto& d : dynamic_) {
            if (d.tag == tag) { out = d.value; return true; }
        }
        return false;
    };

    uint64_t strOff = 0, strSize = 0;
    const bool haveStr = find(DT_SCE_STRTAB, strOff) && find(DT_SCE_STRSIZE, strSize);
    const uint64_t strFile = dynlibOffset_ + strOff;
    const uint64_t strEnd = strFile + strSize;
    if (haveStr && !inFile(strFile, strSize)) fail("SCE string table lies outside the file");

    auto collect = [&](int64_t tag, std::vector<SceNameEntry>& out) {
        for (const auto& d : dynamic_) {
            if (d.tag != tag) continue;
            SceNameEntry e;
            e.rawValue = d.value;
            e.id = static_cast<uint16_t>(d.value >> 48);
            const uint32_t nameOff = static_cast<uint32_t>(d.value & 0xFFFFFFFFu);
            e.name = haveStr ? stringAt(strFile + nameOff, strEnd) : "<no string table>";
            out.push_back(std::move(e));
        }
    };
    collect(DT_SCE_NEEDED_MODULE, neededModules_);
    collect(DT_SCE_IMPORT_LIB, importLibs_);
    collect(DT_SCE_EXPORT_LIB, exportLibs_);
    collect(DT_SCE_MODULE_INFO, moduleInfo_);

    uint64_t v = 0;
    if (find(DT_SCE_RELASZ, v)) {
        relaSize_ = v;
        relaCount_ = static_cast<size_t>(v / sizeof(Elf64Rela));
    }
    find(DT_SCE_RELA, relaOff_);
    if (find(DT_SCE_PLTRELSZ, v)) {
        pltSize_ = v;
        pltRelaCount_ = static_cast<size_t>(v / sizeof(Elf64Rela));
    }
    find(DT_SCE_JMPREL, pltOff_);
    if (haveStr) { strOff_ = strOff; strSize_ = strSize; }

    uint64_t symOff = 0, symSize = 0;
    if (haveStr && find(DT_SCE_SYMTAB, symOff) && find(DT_SCE_SYMTABSZ, symSize)) {
        const uint64_t symFile = dynlibOffset_ + symOff;
        if (!inFile(symFile, symSize)) fail("SCE symbol table lies outside the file");
        symOff_ = symOff;
        symSize_ = symSize;
        totalSymbolCount_ = static_cast<size_t>(symSize / sizeof(Elf64Sym));
        for (size_t i = 0; i < totalSymbolCount_; ++i) {
            const auto sym = readAt<Elf64Sym>(symFile + i * sizeof(Elf64Sym));
            if (sym.shndx == 0) {
                if (sym.name != 0) importedSymbols_.push_back(stringAt(strFile + sym.name, strEnd));
            } else {
                ++exportedSymbolCount_;
            }
        }
    }
}

std::vector<Elf64Rela> ElfFile::readRela(uint64_t dynlibRelOffset, uint64_t size) const {
    std::vector<Elf64Rela> out;
    if (!hasDynlibData_ || size == 0) return out;
    const uint64_t file = dynlibOffset_ + dynlibRelOffset;
    if (!inFile(file, size)) fail("Relocation table lies outside the file");
    const uint64_t n = size / sizeof(Elf64Rela);
    out.reserve(static_cast<size_t>(n));
    for (uint64_t i = 0; i < n; ++i) out.push_back(readAt<Elf64Rela>(file + i * sizeof(Elf64Rela)));
    return out;
}

std::string ElfFile::symbolName(uint32_t index) const {
    if (index >= totalSymbolCount_) return "<bad symbol index>";
    const auto sym = readAt<Elf64Sym>(dynlibOffset_ + symOff_ + index * sizeof(Elf64Sym));
    if (sym.name == 0) return "<unnamed>";
    const uint64_t strFile = dynlibOffset_ + strOff_;
    return stringAt(strFile + sym.name, strFile + strSize_);
}

const char* ElfFile::typeName(uint16_t t) {
    switch (t) {
        case ET_SCE_EXEC: return "ET_SCE_EXEC";
        case ET_SCE_REPLAY_EXEC: return "ET_SCE_REPLAY_EXEC";
        case ET_SCE_RELEXEC: return "ET_SCE_RELEXEC";
        case ET_SCE_STUBLIB: return "ET_SCE_STUBLIB";
        case ET_SCE_DYNEXEC: return "ET_SCE_DYNEXEC";
        case ET_SCE_DYNAMIC: return "ET_SCE_DYNAMIC";
        case 2: return "ET_EXEC";
        case 3: return "ET_DYN";
        default: return "unknown";
    }
}

const char* ElfFile::phdrTypeName(uint32_t t) {
    switch (t) {
        case PT_LOAD: return "PT_LOAD";
        case PT_DYNAMIC: return "PT_DYNAMIC";
        case PT_INTERP: return "PT_INTERP";
        case PT_TLS: return "PT_TLS";
        case PT_GNU_EH_FRAME: return "PT_GNU_EH_FRAME";
        case PT_SCE_RELA: return "PT_SCE_RELA";
        case PT_SCE_DYNLIBDATA: return "PT_SCE_DYNLIBDATA";
        case PT_SCE_PROCPARAM: return "PT_SCE_PROCPARAM";
        case PT_SCE_MODULE_PARAM: return "PT_SCE_MODULE_PARAM";
        case PT_SCE_RELRO: return "PT_SCE_RELRO";
        case PT_SCE_COMMENT: return "PT_SCE_COMMENT";
        case PT_SCE_LIBVERSION: return "PT_SCE_LIBVERSION";
        default: return "unknown";
    }
}

const char* ElfFile::dynTagName(int64_t t) {
    switch (t) {
        case DT_NEEDED: return "DT_NEEDED";
        case DT_INIT: return "DT_INIT";
        case DT_FINI: return "DT_FINI";
        case DT_SONAME: return "DT_SONAME";
        case DT_SCE_IDTABENTSZ: return "DT_SCE_IDTABENTSZ";
        case DT_SCE_FINGERPRINT: return "DT_SCE_FINGERPRINT";
        case DT_SCE_ORIGINAL_FILENAME: return "DT_SCE_ORIGINAL_FILENAME";
        case DT_SCE_MODULE_INFO: return "DT_SCE_MODULE_INFO";
        case DT_SCE_NEEDED_MODULE: return "DT_SCE_NEEDED_MODULE";
        case DT_SCE_MODULE_ATTR: return "DT_SCE_MODULE_ATTR";
        case DT_SCE_EXPORT_LIB: return "DT_SCE_EXPORT_LIB";
        case DT_SCE_IMPORT_LIB: return "DT_SCE_IMPORT_LIB";
        case DT_SCE_EXPORT_LIB_ATTR: return "DT_SCE_EXPORT_LIB_ATTR";
        case DT_SCE_IMPORT_LIB_ATTR: return "DT_SCE_IMPORT_LIB_ATTR";
        case DT_SCE_HASH: return "DT_SCE_HASH";
        case DT_SCE_PLTGOT: return "DT_SCE_PLTGOT";
        case DT_SCE_JMPREL: return "DT_SCE_JMPREL";
        case DT_SCE_PLTREL: return "DT_SCE_PLTREL";
        case DT_SCE_PLTRELSZ: return "DT_SCE_PLTRELSZ";
        case DT_SCE_RELA: return "DT_SCE_RELA";
        case DT_SCE_RELASZ: return "DT_SCE_RELASZ";
        case DT_SCE_RELAENT: return "DT_SCE_RELAENT";
        case DT_SCE_STRTAB: return "DT_SCE_STRTAB";
        case DT_SCE_STRSIZE: return "DT_SCE_STRSIZE";
        case DT_SCE_SYMTAB: return "DT_SCE_SYMTAB";
        case DT_SCE_SYMTABSZ: return "DT_SCE_SYMTABSZ";
        default: return "?";
    }
}

void ElfFile::printReport(std::ostream& os, size_t maxSymbols) const {
    os << "== ELF header ==\n";
    os << "type        : " << hex(header_.type, 4) << " (" << typeName(header_.type) << ")\n";
    os << "entry point : " << hex(header_.entry) << "\n";
    os << "prog headers: " << header_.phnum << "\n\n";

    os << "== Program headers ==\n";
    for (size_t i = 0; i < phdrs_.size(); ++i) {
        const auto& p = phdrs_[i];
        os << "[" << i << "] " << std::left << std::setw(20) << phdrTypeName(p.type) << std::right
           << " off=" << hex(p.offset) << " vaddr=" << hex(p.vaddr)
           << " filesz=" << hex(p.filesz) << " memsz=" << hex(p.memsz)
           << " flags=" << hex(p.flags) << "\n";
    }

    os << "\n== Dynamic entries (" << dynamic_.size() << ") ==\n";
    for (const auto& d : dynamic_) {
        os << std::left << std::setw(28) << dynTagName(d.tag) << std::right
           << " tag=" << hex(static_cast<uint64_t>(d.tag)) << " value=" << hex(d.value) << "\n";
    }

    auto list = [&](const char* title, const std::vector<SceNameEntry>& v) {
        os << "\n== " << title << " (" << v.size() << ") ==\n";
        for (const auto& e : v) os << "  id=" << e.id << "  " << e.name << "\n";
    };
    list("Needed modules", neededModules_);
    list("Import libraries", importLibs_);
    list("Export libraries", exportLibs_);
    list("Module info", moduleInfo_);

    os << "\n== Symbols / relocations ==\n";
    os << "symbols total   : " << totalSymbolCount_ << "\n";
    os << "imports (undef) : " << importedSymbols_.size() << "\n";
    os << "exports (def)   : " << exportedSymbolCount_ << "\n";
    os << "RELA entries    : " << relaCount_ << "\n";
    os << "PLT RELA entries: " << pltRelaCount_ << "\n";
    const size_t n = std::min(maxSymbols, importedSymbols_.size());
    for (size_t i = 0; i < n; ++i) os << "  import: " << importedSymbols_[i] << "\n";
    if (importedSymbols_.size() > n) os << "  ... (" << importedSymbols_.size() - n << " more)\n";
}

} // namespace rawps4::elf
