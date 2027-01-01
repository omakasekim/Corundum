# Changelog

All notable changes to this project will be documented in this file.

## [0.3.1] - 2027-01-02

### Fixed
- A 32-bit shift by a register with a known value was judged by all 64 bits of it: after `r2 = 0x100000001 ll`,
  `w0 <<= w2` was rejected with `InvalidShiftAmount` although `w2` is 1. Only the low half counts now.

## [0.3.0] - 2026-12-24

### Fixed
- `--strict-div` accepted programs that divide by zero: `w2 |= w3` and the 32-bit comparisons `if w2 == w3` / `if w2 != w3` took a register that is non-zero as a 64-bit value (for example `0x100000000`) as proof that the 32-bit result is non-zero.
- Numeric jump offsets counted instructions instead of 8-byte slots, so `if r1 == 0 goto +3` across an `ld_imm64` was encoded with a different target than `llvm-mc` gives, and `disasm` printed offsets that disagreed with `llvm-objdump`. A numeric jump into the middle of an `ld_imm64` is now an error on its line.
- Backward and out-of-range jumps kept their raw offset when bytecode was decoded, so encoding the program again changed it.
- The assembler panicked (undefined behaviour in ReleaseFast) on a memory offset of `- 0x80000000`, and the verifier on a context size above the signed 64-bit range.
- The VM stopped with `DivisionByZero` where RFC 9669 defines the result: quotient 0, remainder equal to the dividend.
- `corundum assemble x.s -o x.s` replaced the source with bytecode; it is now refused, also through links. A failed write or a closed output is one line and exit status 1 instead of a stack trace or a silent success.
- Numbers with a leading zero are octal as in LLVM; `r01` and `1_0` are rejected.
- An unknown option is reported as such instead of being opened as a file; running out of memory is no longer reported as an unreadable file.

### Added
- `w` registers in loads and stores of up to 32 bits (`w2 = *(u32 *)(r1 + 0)`), as clang prints them with `-mcpu=v3`, and hexadecimal jump offsets.
- `formatProgramInsn` for the text of one instruction within its program.
- Fuzz tests for the assembler, the decoder and the soundness of the verifier, and tests of every failed allocation in the commands (24 -> 36 tests).

### Changed
- README: supported and unsupported syntax, error codes, and limits; `corundum_verify_slice` is no longer listed as a C function because its argument is a Zig type.

## [0.2.1] - 2026-12-22

### Fixed
- Security: adding or subtracting a 64-bit constant register to a pointer whose tracked offset was already non-zero (for example `r1 += 8; r2 = 0x7fffffffffffffff ll; r1 += r2`) overflowed the verifier's i64 offset sum. Untrusted bytecode passed to `verify`, `corundum_verify_bytecode` or `corundum_execute_bytecode` crashed the process with an integer-overflow panic in safe builds and was undefined behaviour in ReleaseFast. The sum is now checked; an out-of-range result makes the pointer's offset unknown, so any later dereference is rejected.

### Added
- Regression test covering ctx and stack pointers pushed past the i64 range from either operand position.

## [0.2.0] - 2026-11-20

### Added
- Symbolic eBPF assembler (`src/asm.zig`) with labels, comments, `ld_imm64`, `jmp32`, byte swaps and stack addressing, usable at comptime and runtime, with line-accurate diagnostics.
- Disassembler and exact disassemble-assemble round trip across every instruction class.
- RFC 9669 byte encoding and decoding, including wide `ld_imm64` and rejection of jumps into its continuation slot.
- Reference VM (`src/vm.zig`) with ALU32 zero-extension, signed arithmetic shifts, endianness conversion, a bounded 512-byte stack, context buffer access and custom helper calls. It also runs at comptime.
- Path-sensitive verifier: per-branch register and stack initialization, stack bounds and spill tracking, branch-predicate refinement that proves register divisors non-zero (`--strict-div`), read-only context enforcement and a context size bound (`--ctx-size`), invalid shift and scalar dereference rejection, and detection of fall-through past the program end.
- CLI subcommands `verify`, `assemble`, `disasm`, `run` and `selftest`, with `--json`, `--hex` and `--raw` options.
- C-ABI exports `corundum_verify_bytecode`, `corundum_disassemble_instruction`, `corundum_disassemble_slice` and `corundum_execute_bytecode`.
- Property tests over random valid programs and an adversarial mutation suite that every hostile variant must fail.

## 0.1.0 - 2026-11-08

### Added
- Initial release of Corundum comptime-verified eBPF bytecode assembler and CFG verifier.
- Exhaustive tagged unions (`union(enum)`) modeling ALU, memory, jump, and call operations.
- Comptime DAG validator enforcing forward branch progress, zero cycles, and memory alignment.
- Dual target build delivering native CLI and C-ABI shared library (`libcorundum`).
