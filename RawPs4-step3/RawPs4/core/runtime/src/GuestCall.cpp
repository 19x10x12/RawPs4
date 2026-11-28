#include "rawps4/runtime/GuestCall.h"
#include "rawps4/loader/PlatformMemory.h"
#include "rawps4/runtime/Abi.h"

#include <cstring>
#include <stdexcept>
#include <vector>

namespace rawps4::runtime {

#ifdef RAWPS4_HOST_MS_ABI

namespace {

using EnterFn = uint64_t (RAWPS4_HOSTCALL*)(uint64_t fn, uint64_t a1, uint64_t a2);

void movups(std::vector<uint8_t>& c, int xmm, int disp, bool store) {
    if (xmm >= 8) c.push_back(0x44);                       // REX.R
    c.push_back(0x0F);
    c.push_back(store ? 0x11 : 0x10);
    c.push_back(static_cast<uint8_t>(0x84 | ((xmm & 7) << 3)));  // mod=10 reg=xmm rm=100(SIB)
    c.push_back(0x24);                                     // SIB: [rsp]
    for (int i = 0; i < 4; ++i) c.push_back(static_cast<uint8_t>((disp >> (8 * i)) & 0xFF));
}

EnterFn buildEnterStub() {
    std::vector<uint8_t> c;
    auto put = [&](std::initializer_list<uint8_t> b) { c.insert(c.end(), b.begin(), b.end()); };

    // Save everything Windows treats as non-volatile and SysV code may destroy.
    put({0x53});                // push rbx
    put({0x55});                // push rbp
    put({0x57});                // push rdi
    put({0x56});                // push rsi
    put({0x41, 0x54});          // push r12
    put({0x41, 0x55});          // push r13
    put({0x41, 0x56});          // push r14
    put({0x41, 0x57});          // push r15
    put({0x48, 0x81, 0xEC, 0xA8, 0x00, 0x00, 0x00});   // sub rsp, 0xA8 (xmm6-15 + alignment)
    for (int i = 0; i < 10; ++i) movups(c, 6 + i, i * 16, true);

    put({0x48, 0x89, 0xC8});    // mov rax, rcx   (fn)
    put({0x48, 0x89, 0xD7});    // mov rdi, rdx   (arg1, SysV)
    put({0x4C, 0x89, 0xC6});    // mov rsi, r8    (arg2, SysV)
    put({0xFF, 0xD0});          // call rax

    for (int i = 0; i < 10; ++i) movups(c, 6 + i, i * 16, false);
    put({0x48, 0x81, 0xC4, 0xA8, 0x00, 0x00, 0x00});   // add rsp, 0xA8
    put({0x41, 0x5F});          // pop r15
    put({0x41, 0x5E});          // pop r14
    put({0x41, 0x5D});          // pop r13
    put({0x41, 0x5C});          // pop r12
    put({0x5E});                // pop rsi
    put({0x5F});                // pop rdi
    put({0x5D});                // pop rbp
    put({0x5B});                // pop rbx
    put({0xC3});                // ret

    const size_t page = platform::pageSize();
    const size_t size = (c.size() + page - 1) / page * page;
    void* mem = platform::allocate(nullptr, size);
    if (!mem) throw std::runtime_error("Could not allocate memory for the guest entry stub");
    std::memcpy(mem, c.data(), c.size());
    if (!platform::protect(mem, size, platform::Prot::RX)) {
        throw std::runtime_error("Could not make the guest entry stub executable");
    }
    return reinterpret_cast<EnterFn>(mem);   // lives until the process ends
}

} // namespace

uint64_t callGuest(uint64_t entry, uint64_t arg1, uint64_t arg2) {
    static const EnterFn enter = buildEnterStub();
    return enter(entry, arg1, arg2);
}

#else

uint64_t callGuest(uint64_t entry, uint64_t arg1, uint64_t arg2) {
    using Fn = uint64_t (*)(uint64_t, uint64_t);
    return reinterpret_cast<Fn>(entry)(arg1, arg2);
}

#endif

} // namespace rawps4::runtime
