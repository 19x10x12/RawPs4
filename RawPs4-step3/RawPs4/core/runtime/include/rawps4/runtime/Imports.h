#pragma once
// Import resolution: maps guest symbol names (NIDs) to host functions and
// patches the guest's import slots with generated thunks.

#include "rawps4/loader/ImageMapper.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace rawps4::runtime {

// "ABCDEFGHIJK#A#B" -> "ABCDEFGHIJK" (the part before the first '#').
std::string nidKey(const std::string& symbol);

class ImportRegistry {
public:
    // `fn` must use RAWPS4_HOSTCALL. Up to 6 integer/pointer arguments are supported.
    void add(const std::string& key, void* fn) { map_[key] = fn; }
    void* find(const std::string& key) const {
        auto it = map_.find(key);
        return it == map_.end() ? nullptr : it->second;
    }
private:
    std::unordered_map<std::string, void*> map_;
};

struct BindResult {
    size_t bound = 0;
    std::vector<std::string> missing;  // symbols with no host implementation
};

class ImportBinder {
public:
    ImportBinder() = default;
    ~ImportBinder();
    ImportBinder(const ImportBinder&) = delete;
    ImportBinder& operator=(const ImportBinder&) = delete;

    // Keep the binder alive as long as the guest may run: it owns the thunk memory.
    BindResult bind(loader::MappedImage& image, const ImportRegistry& registry);

private:
    uint8_t* mem_ = nullptr;
    size_t size_ = 0;
};

} // namespace rawps4::runtime
