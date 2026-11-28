#pragma once
// Calling convention handling.
//
// PS4 (guest) code uses System V: args in RDI,RSI,RDX,RCX,R8,R9.
// Windows host code uses Microsoft x64: args in RCX,RDX,R8,R9 (+32 bytes shadow space).
// On Windows every guest->host call therefore goes through a thunk.
// On Linux/macOS the ABIs match, so thunks are plain jumps.
//
// RAWPS4_FORCE_MS_ABI lets a Linux build exercise the Windows code path for testing.

#if defined(_WIN32) || defined(RAWPS4_FORCE_MS_ABI)
#define RAWPS4_HOST_MS_ABI 1
#endif

#if defined(RAWPS4_HOST_MS_ABI) && !defined(_WIN32)
#define RAWPS4_HOSTCALL __attribute__((ms_abi))
#else
#define RAWPS4_HOSTCALL
#endif
