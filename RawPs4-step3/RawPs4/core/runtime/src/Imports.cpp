#include "rawps4/runtime/Imports.h"
#include "rawps4/loader/PlatformMemory.h"
#include "rawps4/runtime/Abi.h"

#include <cstring>
#include <stdexcept>

namespace rawps4::runtime {

namespace {

constexpr size_t kThunkStride = 48;

void emit(uint8_t*& p, std::initializer_list<uint8_t> bytes) {
    for (uint8_t b : bytes) *p++ = b;
}

void emitImm64(uint8_t*& p, uint64_t v) {
    std::memcpy(p, &v, 8);
    p += 8;
}

// Guest (System V) -> host function thunk.
void writeThunk(uint8_t* p, void* target) {
    const uint64_t t = reinterpret_cast<uint64_t>(target);
#ifdef RAWPS4_HOST_MS_ABI
    emit(p, {0x48, 0x83, 0xEC, 0x38});             // sub rsp, 0x38  (shadow space + 2 stack args, keeps 16-byte alignment)
    emit(p, {0x4C, 0x89, 0x44, 0x24, 0x20});       // mov [rsp+0x20], r8   (SysV arg5 -> MS stack arg5)
    emit(p, {0x4C, 0x89, 0x4C, 0x24, 0x28});       // mov [rsp+0x28], r9   (SysV arg6 -> MS stack arg6)
    emit(p, {0x49, 0x89, 0xC9});                   // mov r9, rcx          (arg4)
    emit(p, {0x49, 0x89, 0xD0});                   // mov r8, rdx          (arg3)
    emit(p, {0x48, 0x89, 0xF2});                   // mov rdx, rsi         (arg2)
    emit(p, {0x48, 0x89, 0xF9});                   // mov rcx, rdi         (arg1)
    emit(p, {0x48, 0xB8}); emitImm64(p, t);        // mov rax, target
    emit(p, {0xFF, 0xD0});                         // call rax
    emit(p, {0x48, 0x83, 0xC4, 0x38});             // add rsp, 0x38
    emit(p, {0xC3});                               // ret
#else
    emit(p, {0x48, 0xB8}); emitImm64(p, t);        // mov rax, target
    emit(p, {0xFF, 0xE0});                         // jmp rax
#endif
}

} // namespace

std::string nidKey(const std::string& symbol) {
    const auto pos = symbol.find('#');
    return pos == std::string::npos ? symbol : symbol.substr(0, pos);
}

ImportBinder::~ImportBinder() {
    if (mem_) platform::release(mem_, size_);
}

BindResult ImportBinder::bind(loader::MappedImage& image, const ImportRegistry& registry) {
    const auto& list = image.unresolved();
    const size_t page = platform::pageSize();
    const size_t need = (list.size() + 1) * kThunkStride;   // +1: trap stub
    const size_t total = (need + page - 1) / page * page;

    if (mem_) platform::release(mem_, size_);
    mem_ = static_cast<uint8_t*>(platform::allocate(nullptr, total));
    if (!mem_) throw std::runtime_error("Could not allocate memory for import thunks");
    size_ = total;

    uint8_t* trap = mem_ + list.size() * kThunkStride;
    std::memset(mem_, 0xCC, total);   // int3 everywhere by default

    BindResult result;
    for (size_t i = 0; i < list.size(); ++i) {
        const auto& u = list[i];
        uint8_t* slot = image.hostAddress(u.vaddr, 8);
        if (!slot) throw std::runtime_error("Import slot outside the image");

        void* fn = registry.find(nidKey(u.symbol));
        uint8_t* target = trap;
        if (fn) {
            writeThunk(mem_ + i * kThunkStride, fn);
            target = mem_ + i * kThunkStride;
            ++result.bound;
        } else {
            result.missing.push_back(u.symbol);
        }
        const uint64_t addr = reinterpret_cast<uint64_t>(target);
        std::memcpy(slot, &addr, 8);
    }

    if (!platform::protect(mem_, total, platform::Prot::RX)) {
        throw std::runtime_error("Could not make import thunks executable");
    }
    return result;
}

} // namespace rawps4::runtime
