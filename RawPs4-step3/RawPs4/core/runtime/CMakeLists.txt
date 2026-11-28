add_library(rawps4_runtime STATIC
    src/Imports.cpp
    src/GuestCall.cpp
    src/TestStubs.cpp
)
target_include_directories(rawps4_runtime PUBLIC include)
target_link_libraries(rawps4_runtime PUBLIC rawps4_loader)
if(RAWPS4_FORCE_MS_ABI)
    target_compile_definitions(rawps4_runtime PUBLIC RAWPS4_FORCE_MS_ABI=1)
endif()
