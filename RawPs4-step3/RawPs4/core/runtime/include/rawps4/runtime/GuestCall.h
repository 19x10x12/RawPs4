#pragma once
#include <cstdint>

namespace rawps4::runtime {

// Calls guest (System V) code at `entry` with up to two integer arguments and
// returns RAX. On Windows a generated stub saves the registers/XMM state that
// System V code is allowed to clobber but Windows expects to be preserved.
uint64_t callGuest(uint64_t entry, uint64_t arg1 = 0, uint64_t arg2 = 0);

} // namespace rawps4::runtime
