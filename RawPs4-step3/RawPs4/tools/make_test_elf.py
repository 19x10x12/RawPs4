#!/usr/bin/env python3
"""Generates a tiny synthetic PS4-style ELF for testing parser and loader.
It contains no Sony code or data: every byte is produced here.

Layout: [headers][dynamic][dynlibdata] padded to 0x4000, then a 64-byte data
segment (with .bss) at virtual address 0x404000 holding relocation targets."""
import struct, sys

out = sys.argv[1] if len(sys.argv) > 1 else "synthetic_ps4.elf"
BASE = 0x400000
DATA_OFF = 0x4000
DATA_VADDR = BASE + DATA_OFF

strtab = b"\0libkernel\0libc\0libSceVideoOut\0ABCDEFGHIJK#A#B\0LMNOPQRSTUV#A#B\0exportedFn#A#B\0"
def off(s): return strtab.index(b"\0" + s + b"\0") + 1

syms  = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)                          # null
syms += struct.pack("<IBBHQQ", off(b"ABCDEFGHIJK#A#B"), 0x12, 0, 0, 0, 0)  # 1: import
syms += struct.pack("<IBBHQQ", off(b"LMNOPQRSTUV#A#B"), 0x12, 0, 0, 0, 0)  # 2: import
syms += struct.pack("<IBBHQQ", off(b"exportedFn#A#B"), 0x12, 0, 1, 0x1000, 8)  # 3: export

R = lambda o, t, sym, add: struct.pack("<QQq", o, (sym << 32) | t, add)
rela = R(DATA_VADDR + 0, 8, 0, BASE + 0x200) + R(DATA_VADDR + 16, 6, 2, 0)  # RELATIVE, GLOB_DAT
plt  = R(DATA_VADDR + 8, 7, 1, 0)                                          # JUMP_SLOT

dynlib = strtab + b"\0" * (-len(strtab) % 8)
sym_off = len(dynlib); dynlib += syms
rela_off = len(dynlib); dynlib += rela
plt_off = len(dynlib); dynlib += plt

D = lambda t, v: struct.pack("<qQ", t, v)
dyn  = D(0x6100000F, (1 << 48) | off(b"libkernel"))
dyn += D(0x6100000F, (2 << 48) | off(b"libc"))
dyn += D(0x61000015, (1 << 48) | off(b"libSceVideoOut"))
dyn += D(0x61000035, 0) + D(0x61000037, len(strtab))
dyn += D(0x61000039, sym_off) + D(0x6100003B, len(syms))
dyn += D(0x6100002F, rela_off) + D(0x61000031, len(rela))
dyn += D(0x61000029, plt_off) + D(0x6100002D, len(plt))
dyn += D(0, 0)

# --- guest code (System V ABI), hand assembled, at file offset CODE_OFF ---
CODE_OFF = 0x1000
CODE_VADDR = BASE + CODE_OFF
SLOT_SUM, SLOT_PRINT = DATA_VADDR + 8, DATA_VADDR + 16
MSG = b"Hello from guest code!\n\0"

def rip32(code_len_before, instr_len, target):
    return struct.pack("<i", target - (CODE_VADDR + code_len_before + instr_len))

def build_code(msg_vaddr):
    c = b""
    c += bytes([0x48, 0x83, 0xEC, 0x08])                        # sub rsp, 8
    c += bytes([0x48, 0x8D, 0x3D]) + rip32(len(c), 7, msg_vaddr)  # lea rdi, [rip+msg]
    c += bytes([0xFF, 0x15]) + rip32(len(c), 6, SLOT_PRINT)     # call [print slot]
    c += bytes([0xBF, 1, 0, 0, 0])                              # mov edi, 1
    c += bytes([0xBE, 2, 0, 0, 0])                              # mov esi, 2
    c += bytes([0xBA, 3, 0, 0, 0])                              # mov edx, 3
    c += bytes([0xB9, 4, 0, 0, 0])                              # mov ecx, 4
    c += bytes([0x41, 0xB8, 5, 0, 0, 0])                        # mov r8d, 5
    c += bytes([0x41, 0xB9, 6, 0, 0, 0])                        # mov r9d, 6
    c += bytes([0xFF, 0x15]) + rip32(len(c), 6, SLOT_SUM)       # call [sum slot]
    c += bytes([0x48, 0x83, 0xC0, 0x64])                        # add rax, 100
    c += bytes([0x48, 0x83, 0xC4, 0x08])                        # add rsp, 8
    c += bytes([0xC3])                                          # ret
    return c

code_len = len(build_code(0))
code = build_code(CODE_VADDR + code_len) + MSG

phnum = 4
dyn_off = 64 + phnum * 56
dynlib_off = dyn_off + len(dyn)
assert dynlib_off + len(dynlib) <= DATA_OFF

eh = b"\x7fELF" + bytes([2, 1, 1, 9]) + b"\0" * 8
eh += struct.pack("<HHIQQQIHHHHHH", 0xFE10, 62, 1, CODE_VADDR, 64, 0, 0, 64, 56, phnum, 0, 0, 0)

P = lambda *a: struct.pack("<IIQQQQQQ", *a)
ph  = P(1, 5, 0, BASE, BASE, DATA_OFF, DATA_OFF, 0x4000)                  # R+X: headers/code
ph += P(1, 6, DATA_OFF, DATA_VADDR, DATA_VADDR, 64, 0x2000, 0x4000)       # R+W: data + bss
ph += P(2, 4, dyn_off, 0x500000, 0, len(dyn), len(dyn), 8)
ph += P(0x61000000, 4, dynlib_off, 0, 0, len(dynlib), len(dynlib), 16)

body = eh + ph + dyn + dynlib
body += b"\0" * (CODE_OFF - len(body))
body += code
assert len(body) <= DATA_OFF
body += b"\0" * (DATA_OFF - len(body))
body += b"\xAA" * 64  # recognisable data bytes

with open(out, "wb") as f:
    f.write(body)
print("wrote", out)
