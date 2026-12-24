# Corundum

Comptime-Verified eBPF Bytecode Assembler & CFG Verifier

A domain-specific assembler and safety validator that encodes, disassembles, and verifies Linux eBPF / BPF-extended instruction sequences entirely at compile time using Zig.

## Architecture

- Comptime Verification: Models the eBPF register set (R0 through R10) and DAG invariants directly within the Zig type system. Any cyclic jump, unaligned 64-bit memory load, or uninitialized register read triggers a compile error before binary emission.
- Exhaustive Tagged Unions: Uses `union(enum)` variants for ALU, branch, memory, and call instructions, so the compiler checks that every instruction kind is handled.
- Zero External Dependencies: Builds both a standalone CLI verification binary and a C-ABI shared library (`libcorundum.so` / `libcorundum.dylib`) in a single step (`zig build`).
- Hostile DAG Defense: Bounds maximum instruction sequences and enforces forward-progress branch invariants to prevent unbounded execution loops.

## Assembler, VM and CLI (0.2.0)

The assembler accepts the LLVM and kernel BPF text syntax (`r0 = *(u32 *)(r1 + 0)`, `if r2 == 0 goto label`, `r0 = 0x100000000 ll`, `r0 = be32 r0`). Numeric jumps (`goto +3`) count 8-byte slots, so an `ld_imm64` counts twice, as in `llvm-mc` and `llvm-objdump`. One line holds one instruction: `;`, `#` and `//` start a comment (LLVM reads `;` as a separator).

Not supported: atomics, `gotol`, `may_goto`, signed division, sign-extending moves and loads, map file descriptors in `ld_imm64`, and calls between BPF functions.

```bash
cat > filter.s <<'ASM'
  ; accept packets whose first byte is 0x45 (IPv4, 20-byte header)
  r2 = *(u8 *)(r1 + 0)
  if r2 == 0x45 goto accept
  r0 = 0
  exit
accept:
  r0 = 1
  exit
ASM
./zig-out/bin/corundum verify filter.s --ctx-size 64 --strict-div
./zig-out/bin/corundum assemble filter.s -o filter.bin --verify --hex
./zig-out/bin/corundum disasm filter.bin
./zig-out/bin/corundum run filter.s --ctx-hex 45000054 --json
./zig-out/bin/corundum selftest --json
```

The verifier walks every path through the program. It tracks which registers and stack slots are initialized on each branch, bounds stack accesses (pointer offset arithmetic is overflow-checked, and a pointer whose offset leaves the tracked range can no longer be dereferenced), refuses writes to the read-only context, and with `--strict-div` requires a proof from branch predicates that a register divisor is non-zero. A conditional or unconditional jump must go forward by at least one slot; `goto +0` is rejected like a backward jump. A register whose value is known to be zero is rejected as a divisor, and a known shift amount outside 0 to 63 (0 to 31 for `w` registers) is rejected as well, with or without `--strict-div`. The proof for a 32-bit division (`w0 /= w2`) needs a known constant, because a non-zero 64-bit value can have a zero low half.

The reference VM executes only programs that pass verification. Without `--strict-div` a register divisor may be zero; as RFC 9669 defines, the quotient is then 0 and the remainder is the dividend.

## Building and Testing

```bash
# Run test suite with comptime proofs
zig build test

# Build CLI utility and shared library
zig build -Doptimize=ReleaseFast
```

## C-ABI Interface

```c
int32_t corundum_verify_bytecode(const uint8_t* code, size_t len);
size_t  corundum_disassemble_instruction(const uint8_t* insn, char* out, size_t cap);
size_t  corundum_disassemble_slice(const uint8_t* code, size_t len, char* out, size_t cap);
int32_t corundum_execute_bytecode(const uint8_t* code, size_t len,
                                  const uint8_t* ctx, size_t ctx_len, uint64_t* out_r0);
```

Status functions return 0 on success and a negative code otherwise: -1 to -18 for verifier errors, -100 to -108 for malformed bytecode, -200 to -204 for VM errors. The disassembly functions return the number of characters written, or 0 when the bytecode is malformed or the buffer is too small. `corundum_disassemble_instruction` reads exactly 8 bytes and therefore returns 0 for the 16-byte `ld_imm64`; use `corundum_disassemble_slice` for programs. `corundum_verify_slice` takes Zig `Insn` values and is meant for Zig callers only.

## License

MIT License - Copyright (c) 2026 Jeong Hoon Kim
