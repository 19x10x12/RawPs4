#pragma once
#include "rawps4/runtime/Imports.h"

namespace rawps4::runtime {

// Fake host functions for the synthetic test ELF (NIDs "ABCDEFGHIJK" and "LMNOPQRSTUV").
// Real system library functions will live in their own modules later.
void registerTestStubs(ImportRegistry& registry);

} // namespace rawps4::runtime
