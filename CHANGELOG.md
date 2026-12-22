# Changelog

All notable changes to this project will be documented in this file.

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
