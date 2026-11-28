#include "rawps4/runtime/TestStubs.h"
#include "rawps4/runtime/Abi.h"

#include <cstdio>

namespace rawps4::runtime {

namespace {

uint64_t RAWPS4_HOSTCALL hostSum6(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    std::printf("[host] sum6(%llu, %llu, %llu, %llu, %llu, %llu)\n",
                (unsigned long long)a, (unsigned long long)b, (unsigned long long)c,
                (unsigned long long)d, (unsigned long long)e, (unsigned long long)f);
    return a + b + c + d + e + f;
}

uint64_t RAWPS4_HOSTCALL hostPrint(const char* message) {
    std::printf("[host] guest says: %s", message);
    return 0;
}

} // namespace

void registerTestStubs(ImportRegistry& registry) {
    registry.add("ABCDEFGHIJK", reinterpret_cast<void*>(&hostSum6));
    registry.add("LMNOPQRSTUV", reinterpret_cast<void*>(&hostPrint));
}

} // namespace rawps4::runtime
