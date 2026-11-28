#include "rawps4/elf/ElfFile.h"
#include "rawps4/loader/ImageMapper.h"
#include "rawps4/runtime/GuestCall.h"
#include "rawps4/runtime/Imports.h"
#include "rawps4/runtime/TestStubs.h"

#include <cstring>
#include <iostream>

namespace {

void usage() {
    std::cout <<
        "RawPs4 relinker (early development)\n\n"
        "Usage:\n"
        "  rawps4-relinker --inspect <input.elf>\n"
        "  rawps4-relinker --map <input.elf>      (maps segments in memory, runs nothing)\n"
        "  rawps4-relinker --run <input.elf>      (EXECUTES the ELF's code in this process!)\n"
        "  rawps4-relinker <input.elf> <output.exe>      (not implemented yet)\n\n"
        "Input must be a decrypted ELF that you obtained legally.\n"
        "RawPs4 does not decrypt, extract or distribute any game files.\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0) {
        usage();
        return argc < 2 ? 1 : 0;
    }

    try {
        if (std::strcmp(argv[1], "--inspect") == 0) {
            if (argc < 3) { usage(); return 1; }
            const auto elf = rawps4::elf::ElfFile::load(argv[2]);
            elf.printReport(std::cout);
            return 0;
        }

        if (std::strcmp(argv[1], "--map") == 0) {
            if (argc < 3) { usage(); return 1; }
            const auto elf = rawps4::elf::ElfFile::load(argv[2]);
            const auto image = rawps4::loader::MappedImage::map(elf);
            image.printReport(std::cout);
            return 0;
        }

        if (std::strcmp(argv[1], "--run") == 0) {
            if (argc < 3) { usage(); return 1; }
            const auto elf = rawps4::elf::ElfFile::load(argv[2]);
            auto image = rawps4::loader::MappedImage::map(elf);

            rawps4::runtime::ImportRegistry registry;
            rawps4::runtime::registerTestStubs(registry);
            rawps4::runtime::ImportBinder binder;
            const auto bound = binder.bind(image, registry);
            std::cout << "imports bound: " << bound.bound << ", missing: " << bound.missing.size() << "\n";
            for (const auto& m : bound.missing) std::cout << "  missing: " << m << "\n";
            if (!bound.missing.empty()) {
                std::cerr << "Refusing to run: unresolved imports.\n";
                return 3;
            }

            std::cout << "calling entry at " << std::hex << image.entryHostAddress() << std::dec << "\n";
            const uint64_t rax = rawps4::runtime::callGuest(image.entryHostAddress());
            std::cout << "guest returned " << rax << "\n";
            return 0;
        }

        // Validate the input even though conversion does not exist yet.
        (void)rawps4::elf::ElfFile::load(argv[1]);
        std::cerr << "Conversion to a Windows executable is not implemented yet.\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
