add_library(rawps4_elf STATIC
    src/elf/ElfFile.cpp
)
target_include_directories(rawps4_elf PUBLIC include)

add_executable(rawps4-relinker main.cpp)
target_link_libraries(rawps4-relinker PRIVATE rawps4_elf rawps4_loader rawps4_runtime)
