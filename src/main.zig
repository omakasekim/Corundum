// Copyright (c) 2026 jk9576. All rights reserved.
// Corundum: Comptime-Verified eBPF Bytecode Assembler & CFG Verifier
// Licensed under the MIT License.

const std = @import("std");
pub const ebpf = @import("ebpf.zig");
pub const assembler = @import("asm.zig");
pub const vm = @import("vm.zig");

// ============================================================================
// C-ABI Shared Library Interface
// ============================================================================

fn verifierErrToCode(err: ebpf.VerifierError) i32 {
    return switch (err) {
        error.ProgramEmpty => -1,
        error.ProgramTooLarge => -2,
        error.MissingExitInstruction => -3,
        error.CyclicJumpDetected => -4,
        error.JumpOutOfBounds => -5,
        error.UnalignedMemoryAccess => -6,
        error.ReadOnlyRegisterModified => -7,
        error.UninitializedRegisterRead => -8,
        error.DivisionByZero => -9,
        error.InvalidRegister => -10,
        error.InvalidOpcode => -11,
        error.StackOutOfBounds => -12,
        error.InvalidPointerDereference => -13,
        error.UninitializedStackRead => -14,
        error.InvalidShiftAmount => -15,
        error.InvalidHelperCall => -16,
        error.InvalidPointerArithmetic => -17,
        error.ControlFlowTooComplex => -18,
    };
}

fn codecErrToCode(err: ebpf.CodecError) i32 {
    return switch (err) {
        error.BufferTooSmall => -100,
        error.TruncatedInstruction => -101,
        error.TruncatedWideInstruction => -102,
        error.InvalidWideContinuation => -103,
        error.InvalidOpcode => -104,
        error.InvalidRegister => -105,
        error.NonZeroReservedField => -106,
        error.JumpIntoWideInstruction => -107,
        error.OffsetOverflow => -108,
        error.ProgramTooLarge => -2,
    };
}

fn vmErrToCode(err: vm.VmError) i32 {
    return switch (err) {
        error.StepLimitExceeded => -200,
        error.DivisionByZero => -9,
        error.MemoryOutOfBounds => -201,
        error.UnalignedAccess => -6,
        error.ReadOnlyMemoryWrite => -202,
        error.InvalidProgramCounter => -203,
        error.InvalidRegister => -10,
        error.InvalidInstruction => -11,
        error.UnsupportedHelper => -204,
    };
}

/// Verify an array of structured `ebpf.Insn` instructions. Returns 0 on PASS, negative error code on failure.
pub export fn corundum_verify_slice(ptr: [*]const ebpf.Insn, count: usize) i32 {
    const slice = ptr[0..count];
    ebpf.Verifier.verify(slice) catch |err| {
        return verifierErrToCode(err);
    };
    return 0; // PASS
}

/// Verify raw little-endian RFC 9669 eBPF bytecode directly (`code_len` in bytes).
/// Returns 0 on PASS, or a negative codec/verifier error code on failure.
pub export fn corundum_verify_bytecode(code_ptr: [*]const u8, code_len: usize) i32 {
    if (code_len == 0) return -1;
    const bytes = code_ptr[0..code_len];
    var insn_buf: [ebpf.max_program_insns]ebpf.Insn = undefined;
    const count = ebpf.decodeBytes(bytes, &insn_buf) catch |err| {
        return codecErrToCode(err);
    };
    ebpf.Verifier.verify(insn_buf[0..count]) catch |err| {
        return verifierErrToCode(err);
    };
    return 0;
}

/// Disassemble a single 8-byte RFC 9669 instruction at `inst_ptr` into `out_buf[0..buf_cap]`.
/// Writes a NUL terminator when space allows and returns the number of characters written (excluding NUL),
/// or 0 on decode/buffer error.
pub export fn corundum_disassemble_instruction(inst_ptr: [*]const u8, out_buf: [*]u8, buf_cap: usize) usize {
    if (buf_cap == 0) return 0;
    const raw = inst_ptr[0..8];
    const text = assembler.disassembleSingleRaw(raw, out_buf[0..buf_cap]) catch return 0;
    if (text.len < buf_cap) out_buf[text.len] = 0;
    return text.len;
}

/// Disassemble a raw RFC 9669 bytecode slice (including 16-byte `ld_imm64`) into newline-separated
/// canonical assembly in `out_buf[0..buf_cap]`. Returns bytes written (excluding NUL), or 0 on error.
pub export fn corundum_disassemble_slice(
    code_ptr: [*]const u8,
    code_len: usize,
    out_buf: [*]u8,
    buf_cap: usize,
) usize {
    if (code_len == 0 or buf_cap == 0) return 0;
    const bytes = code_ptr[0..code_len];
    var insn_buf: [ebpf.max_program_insns]ebpf.Insn = undefined;
    const count = ebpf.decodeBytes(bytes, &insn_buf) catch return 0;

    var pos: usize = 0;
    for (0..count) |idx| {
        if (pos >= buf_cap) return 0;
        const written = assembler.formatProgramInsn(insn_buf[0..count], idx, out_buf[pos..buf_cap]) catch return 0;
        pos += written.len;
        if (idx + 1 < count) {
            if (pos >= buf_cap) return 0;
            out_buf[pos] = '\n';
            pos += 1;
        }
    }
    if (pos < buf_cap) out_buf[pos] = 0;
    return pos;
}

/// Decode, verify (against `ctx_len`), and execute raw RFC 9669 bytecode on the deterministic VM.
/// Writes the resulting R0 return value to `out_r0`. Returns 0 on success, negative error code on failure.
pub export fn corundum_execute_bytecode(
    code_ptr: [*]const u8,
    code_len: usize,
    ctx_ptr: ?[*]const u8,
    ctx_len: usize,
    out_r0: *u64,
) i32 {
    if (code_len == 0) return -1;
    const bytes = code_ptr[0..code_len];
    var insn_buf: [ebpf.max_program_insns]ebpf.Insn = undefined;
    const count = ebpf.decodeBytes(bytes, &insn_buf) catch |err| {
        return codecErrToCode(err);
    };
    const ctx: []const u8 = if (ctx_ptr) |p| p[0..ctx_len] else &.{};
    ebpf.Verifier.verifyWithOptions(insn_buf[0..count], .{ .ctx_size = ctx.len }) catch |err| {
        return verifierErrToCode(err);
    };
    const res = vm.Vm.run(insn_buf[0..count], ctx, .{}) catch |err| {
        return vmErrToCode(err);
    };
    out_r0.* = res.r0;
    return 0;
}

// ============================================================================
// CLI Tool
// ============================================================================

fn parseHexBytes(gpa: std.mem.Allocator, hex_in: []const u8) ![]u8 {
    var clean = std.ArrayList(u8).empty;
    defer clean.deinit(gpa);
    var i: usize = 0;
    while (i < hex_in.len) : (i += 1) {
        const c = hex_in[i];
        if (c == ' ' or c == '\t' or c == '_' or c == ':' or c == '-') continue;
        if (c == '0' and i + 1 < hex_in.len and (hex_in[i + 1] == 'x' or hex_in[i + 1] == 'X')) {
            i += 1;
            continue;
        }
        try clean.append(gpa, c);
    }
    if (clean.items.len % 2 != 0) return error.InvalidHexLength;
    const out = try gpa.alloc(u8, clean.items.len / 2);
    errdefer gpa.free(out);
    for (0..out.len) |b| {
        out[b] = std.fmt.parseUnsigned(u8, clean.items[b * 2 .. b * 2 + 2], 16) catch return error.InvalidHexDigit;
    }
    return out;
}

fn loadProgramFromFile(
    io: std.Io,
    gpa: std.mem.Allocator,
    path: []const u8,
    raw_mode: bool,
    out_insns: []ebpf.Insn,
    err_w: *std.Io.Writer,
) !?usize {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(2 * 1024 * 1024)) catch |err| {
        if (err == error.OutOfMemory) return err;
        try err_w.print("corundum: failed to read '{s}': {s}\n", .{ path, @errorName(err) });
        return null;
    };
    defer gpa.free(data);

    if (raw_mode) {
        const count = ebpf.decodeBytes(data, out_insns) catch |err| {
            try err_w.print("corundum: bytecode decode error in '{s}': {s}\n", .{ path, @errorName(err) });
            return null;
        };
        return count;
    }

    switch (assembler.Assembler.assembleDiagnose(data, out_insns)) {
        .ok => |count| return count,
        .err => |d| {
            try err_w.print("corundum: assembly error in '{s}' at line {d}: {s}\n", .{ path, d.line, @errorName(d.err) });
            return null;
        },
    }
}

fn printHelp(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Corundum: Comptime-Verified eBPF Bytecode Assembler, CFG Verifier & Reference VM
        \\
        \\Usage:
        \\  corundum                                      Run built-in comptime-verified demo
        \\  corundum verify <file> [options]              Verify symbolic assembly or raw bytecode
        \\  corundum assemble <file> [-o <out>] [options] Assemble symbolic eBPF text to RFC 9669 bytecode
        \\  corundum disasm <file.bin>                    Disassemble raw RFC 9669 bytecode
        \\  corundum run <file> [options]                 Verify and execute eBPF program on reference VM
        \\  corundum selftest [--json]                    Run embedded verification & execution matrix
        \\  corundum help                                 Show this help message
        \\
        \\Options:
        \\  --raw                 Treat input file as raw 8-byte RFC 9669 binary bytecode
        \\  --json                Emit machine-readable JSON output
        \\  --verify              Verify program before emitting assembled bytecode
        \\  --hex                 Print hex dump of encoded 8-byte instruction words
        \\  --strict-div          Require static proof that register divisors are non-zero
        \\  --ctx-size <bytes>    Enforce context buffer size bound during verification
        \\  --ctx-hex <hex>       Provide hex-encoded context bytes for `run`
        \\  -o <path>             Output path for raw binary bytecode in `assemble`
        \\
    );
}

fn isOption(arg: []const u8) bool {
    return arg.len > 1 and arg[0] == '-';
}

fn unknownOption(err_w: *std.Io.Writer, arg: []const u8) !u8 {
    try err_w.print("corundum: unknown option '{s}' (run 'corundum help')\n", .{arg});
    return 2;
}

/// True when both paths name the same existing file, also through links.
fn sameFile(io: std.Io, a: []const u8, b: []const u8) bool {
    const cwd = std.Io.Dir.cwd();
    const sa = cwd.statFile(io, a, .{}) catch return false;
    const sb = cwd.statFile(io, b, .{}) catch return false;
    return sa.inode == sb.inode and sa.size == sb.size and std.meta.eql(sa.mtime, sb.mtime);
}

fn cmdVerify(
    io: std.Io,
    gpa: std.mem.Allocator,
    args: []const []const u8,
    out_w: *std.Io.Writer,
    err_w: *std.Io.Writer,
) !u8 {
    var file_path: ?[]const u8 = null;
    var raw_mode = false;
    var json_mode = false;
    var opts = ebpf.VerifyOptions{};

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--raw")) {
            raw_mode = true;
        } else if (std.mem.eql(u8, a, "--json")) {
            json_mode = true;
        } else if (std.mem.eql(u8, a, "--strict-div")) {
            opts.require_proven_nonzero_div = true;
        } else if (std.mem.eql(u8, a, "--ctx-size")) {
            if (i + 1 >= args.len) {
                try err_w.writeAll("corundum: --ctx-size requires a byte count\n");
                return 2;
            }
            i += 1;
            opts.ctx_size = std.fmt.parseUnsigned(usize, args[i], 10) catch {
                try err_w.writeAll("corundum: invalid integer for --ctx-size\n");
                return 2;
            };
        } else if (isOption(a)) {
            return unknownOption(err_w, a);
        } else if (file_path == null) {
            file_path = a;
        } else {
            try err_w.print("corundum: unexpected argument '{s}'\n", .{a});
            return 2;
        }
    }

    const path = file_path orelse {
        try err_w.writeAll("corundum: verify requires an input file path\n");
        return 2;
    };

    const insn_buf = try gpa.alloc(ebpf.Insn, ebpf.max_program_insns);
    defer gpa.free(insn_buf);

    const count = (try loadProgramFromFile(io, gpa, path, raw_mode, insn_buf, err_w)) orelse return 1;
    const prog = insn_buf[0..count];

    switch (ebpf.Verifier.diagnose(prog, opts)) {
        .ok => |rep| {
            if (json_mode) {
                if (rep.exit_r0_const) |cval| {
                    try out_w.print(
                        "{{\"status\":\"ok\",\"insn_count\":{d},\"encoded_slots\":{d},\"reachable_insns\":{d},\"unreachable_insns\":{d},\"exit_count\":{d},\"branch_count\":{d},\"helper_calls\":{d},\"max_stack_depth\":{d},\"uses_ctx\":{},\"proved_nonzero_divs\":{d},\"exit_r0_const\":{d}}}\n",
                        .{ rep.insn_count, rep.encoded_slots, rep.reachable_insns, rep.unreachable_insns, rep.exit_count, rep.branch_count, rep.helper_calls, rep.max_stack_depth, rep.uses_ctx, rep.proved_nonzero_divs, cval },
                    );
                } else {
                    try out_w.print(
                        "{{\"status\":\"ok\",\"insn_count\":{d},\"encoded_slots\":{d},\"reachable_insns\":{d},\"unreachable_insns\":{d},\"exit_count\":{d},\"branch_count\":{d},\"helper_calls\":{d},\"max_stack_depth\":{d},\"uses_ctx\":{},\"proved_nonzero_divs\":{d},\"exit_r0_const\":null}}\n",
                        .{ rep.insn_count, rep.encoded_slots, rep.reachable_insns, rep.unreachable_insns, rep.exit_count, rep.branch_count, rep.helper_calls, rep.max_stack_depth, rep.uses_ctx, rep.proved_nonzero_divs },
                    );
                }
            } else {
                try out_w.print(
                    "PASS: {s} ({d} insns, {d} slots, {d} reachable, {d} exits, max_stack={d}B, uses_ctx={})\n",
                    .{ path, rep.insn_count, rep.encoded_slots, rep.reachable_insns, rep.exit_count, rep.max_stack_depth, rep.uses_ctx },
                );
            }
            return 0;
        },
        .err => |d| {
            var line_buf: [128]u8 = undefined;
            const insn_str = if (d.pc < prog.len)
                (assembler.formatProgramInsn(prog, d.pc, &line_buf) catch "<insn>")
            else
                "<eof>";
            if (json_mode) {
                try out_w.print(
                    "{{\"status\":\"error\",\"pc\":{d},\"error\":\"{s}\",\"insn\":\"{s}\"}}\n",
                    .{ d.pc, @errorName(d.err), insn_str },
                );
            } else {
                try err_w.print("FAIL: {s} at pc {d} ({s}): {s}\n", .{ path, d.pc, insn_str, @errorName(d.err) });
            }
            return 1;
        },
    }
}

fn cmdAssemble(
    io: std.Io,
    gpa: std.mem.Allocator,
    args: []const []const u8,
    out_w: *std.Io.Writer,
    err_w: *std.Io.Writer,
) !u8 {
    var file_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var do_verify = false;
    var show_hex = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--verify")) {
            do_verify = true;
        } else if (std.mem.eql(u8, a, "--hex")) {
            show_hex = true;
        } else if (std.mem.eql(u8, a, "-o")) {
            if (i + 1 >= args.len) {
                try err_w.writeAll("corundum: -o requires an output file path\n");
                return 2;
            }
            i += 1;
            out_path = args[i];
        } else if (isOption(a)) {
            return unknownOption(err_w, a);
        } else if (file_path == null) {
            file_path = a;
        } else {
            try err_w.print("corundum: unexpected argument '{s}'\n", .{a});
            return 2;
        }
    }

    const path = file_path orelse {
        try err_w.writeAll("corundum: assemble requires an input file path\n");
        return 2;
    };

    const insn_buf = try gpa.alloc(ebpf.Insn, ebpf.max_program_insns);
    defer gpa.free(insn_buf);

    const count = (try loadProgramFromFile(io, gpa, path, false, insn_buf, err_w)) orelse return 1;
    const prog = insn_buf[0..count];

    if (do_verify) {
        switch (ebpf.Verifier.diagnose(prog, .{})) {
            .ok => {},
            .err => |d| {
                try err_w.print("corundum: verification failed at pc {d}: {s}\n", .{ d.pc, @errorName(d.err) });
                return 1;
            },
        }
    }

    const byte_len = ebpf.encodedByteLen(prog);
    const bytes = try gpa.alloc(u8, byte_len);
    defer gpa.free(bytes);
    _ = ebpf.encodeBytes(prog, bytes) catch |err| {
        try err_w.print("corundum: cannot encode '{s}': {s}\n", .{ path, @errorName(err) });
        return 1;
    };

    if (out_path) |op| {
        if (sameFile(io, path, op)) {
            try err_w.print("corundum: refusing to overwrite the source '{s}'\n", .{path});
            return 1;
        }
        std.Io.Dir.cwd().writeFile(io, .{ .sub_path = op, .data = bytes }) catch |err| {
            try err_w.print("corundum: cannot write '{s}': {s}\n", .{ op, @errorName(err) });
            return 1;
        };
        if (!show_hex) {
            try out_w.print("Assembled {d} instructions ({d} bytes) -> {s}\n", .{ count, byte_len, op });
        }
    }

    if (show_hex or out_path == null) {
        const slots = byte_len / 8;
        for (0..slots) |s| {
            const w = bytes[s * 8 ..][0..8];
            try out_w.print(
                "{d: >4}: {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2}\n",
                .{ s, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7] },
            );
        }
    }

    return 0;
}

fn cmdDisasm(
    io: std.Io,
    gpa: std.mem.Allocator,
    args: []const []const u8,
    out_w: *std.Io.Writer,
    err_w: *std.Io.Writer,
) !u8 {
    if (args.len > 0 and isOption(args[0])) return unknownOption(err_w, args[0]);
    if (args.len != 1) {
        try err_w.writeAll("corundum: disasm requires exactly one raw bytecode file path\n");
        return 2;
    }

    const data = std.Io.Dir.cwd().readFileAlloc(io, args[0], gpa, .limited(2 * 1024 * 1024)) catch |err| {
        if (err == error.OutOfMemory) return err;
        try err_w.print("corundum: failed to read '{s}': {s}\n", .{ args[0], @errorName(err) });
        return 1;
    };
    defer gpa.free(data);

    const insn_buf = try gpa.alloc(ebpf.Insn, ebpf.max_program_insns);
    defer gpa.free(insn_buf);

    const count = ebpf.decodeBytes(data, insn_buf) catch |err| {
        try err_w.print("corundum: decode failed: {s}\n", .{@errorName(err)});
        return 1;
    };

    var slot_pc: usize = 0;
    var text_buf: [128]u8 = undefined;
    for (insn_buf[0..count], 0..) |insn, idx| {
        const w = data[slot_pc * 8 ..][0..8];
        const text = try assembler.formatProgramInsn(insn_buf[0..count], idx, &text_buf);
        try out_w.print(
            "{d: >4} [{d: >4}]: {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2}    {s}\n",
            .{ idx, slot_pc, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], text },
        );
        if (insn.slotCount() == 2) {
            const w2 = data[(slot_pc + 1) * 8 ..][0..8];
            try out_w.print(
                "     [{d: >4}]: {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2}    ; imm64 hi\n",
                .{ slot_pc + 1, w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7] },
            );
        }
        slot_pc += insn.slotCount();
    }
    return 0;
}

fn cmdRun(
    io: std.Io,
    gpa: std.mem.Allocator,
    args: []const []const u8,
    out_w: *std.Io.Writer,
    err_w: *std.Io.Writer,
) !u8 {
    var file_path: ?[]const u8 = null;
    var raw_mode = false;
    var json_mode = false;
    var strict_div = false;
    var ctx_hex: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--raw")) {
            raw_mode = true;
        } else if (std.mem.eql(u8, a, "--json")) {
            json_mode = true;
        } else if (std.mem.eql(u8, a, "--strict-div")) {
            strict_div = true;
        } else if (std.mem.eql(u8, a, "--ctx-hex")) {
            if (i + 1 >= args.len) {
                try err_w.writeAll("corundum: --ctx-hex requires a hex byte string\n");
                return 2;
            }
            i += 1;
            ctx_hex = args[i];
        } else if (isOption(a)) {
            return unknownOption(err_w, a);
        } else if (file_path == null) {
            file_path = a;
        } else {
            try err_w.print("corundum: unexpected argument '{s}'\n", .{a});
            return 2;
        }
    }

    const path = file_path orelse {
        try err_w.writeAll("corundum: run requires an input file path\n");
        return 2;
    };

    const ctx_bytes: []u8 = if (ctx_hex) |h|
        parseHexBytes(gpa, h) catch |err| {
            if (err == error.OutOfMemory) return err;
            try err_w.writeAll("corundum: invalid --ctx-hex payload\n");
            return 2;
        }
    else
        try gpa.alloc(u8, 0);
    defer gpa.free(ctx_bytes);

    const insn_buf = try gpa.alloc(ebpf.Insn, ebpf.max_program_insns);
    defer gpa.free(insn_buf);

    const count = (try loadProgramFromFile(io, gpa, path, raw_mode, insn_buf, err_w)) orelse return 1;
    const prog = insn_buf[0..count];

    const res = vm.Vm.executeVerified(
        prog,
        ctx_bytes,
        .{ .ctx_size = ctx_bytes.len, .require_proven_nonzero_div = strict_div },
        .{},
    ) catch |err| {
        if (json_mode) {
            try out_w.print("{{\"status\":\"error\",\"error\":\"{s}\"}}\n", .{@errorName(err)});
        } else {
            try err_w.print("corundum: execution/verification failed: {s}\n", .{@errorName(err)});
        }
        return 1;
    };

    if (json_mode) {
        try out_w.print(
            "{{\"status\":\"ok\",\"r0\":{d},\"r0_hex\":\"0x{x}\",\"steps\":{d},\"max_stack_used\":{d},\"helper_calls\":{d},\"verified_insns\":{d}}}\n",
            .{ res.exec.r0, res.exec.r0, res.exec.steps, res.exec.max_stack_used, res.exec.helper_calls, res.report.insn_count },
        );
    } else {
        try out_w.print(
            "OK: r0={d} (0x{x}), steps={d}, stack={d}B (verified max={d}B), helpers={d}\n",
            .{ res.exec.r0, res.exec.r0, res.exec.steps, res.exec.max_stack_used, res.report.max_stack_depth, res.exec.helper_calls },
        );
    }
    return 0;
}

fn cmdSelftest(args: []const []const u8, out_w: *std.Io.Writer, err_w: *std.Io.Writer) !u8 {
    var json_mode = false;
    for (args) |a| {
        if (!std.mem.eql(u8, a, "--json")) return unknownOption(err_w, a);
        json_mode = true;
    }

    const prog_pkt = comptime assembler.Assembler.comptimeAssembleAndVerify(
        \\  r2 = *(u16 *)(r1 + 0)
        \\  r2 = be16 r2
        \\  if r2 != 0x0800 goto drop
        \\  r3 = *(u32 *)(r1 + 4)
        \\  r3 = be32 r3
        \\  r0 = r3
        \\  exit
        \\drop:
        \\  r0 = 0
        \\  exit
    );
    const pkt = [_]u8{ 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc };
    const exec_pkt = try vm.Vm.executeVerified(&prog_pkt, &pkt, .{}, .{});
    const pkt_ok = exec_pkt.exec.r0 == 1500;

    // Encode/decode round-trip check
    var bytes_buf: [256]u8 = undefined;
    const blen = try ebpf.encodeBytes(&prog_pkt, &bytes_buf);
    var dec_buf: [32]ebpf.Insn = undefined;
    const dlen = try ebpf.decodeBytes(bytes_buf[0..blen], &dec_buf);
    const codec_ok = dlen == prog_pkt.len;

    // Adversarial rejection check (uninitialized stack read)
    const hostile = [_]ebpf.Insn{
        .{ .load = .{ .dst = .r0, .src = .r10, .off = -8, .size = 3 } },
        .exit,
    };
    const hostile_rejected = if (ebpf.Verifier.verify(&hostile)) false else |err| err == error.UninitializedStackRead;

    const all_pass = pkt_ok and codec_ok and hostile_rejected;
    if (json_mode) {
        try out_w.print(
            "{{\"status\":\"{s}\",\"checks\":{{\"packet_filter_vm\":{},\"rfc9669_roundtrip\":{},\"hostile_stack_leak_rejected\":{}}}}}\n",
            .{ if (all_pass) "ok" else "fail", pkt_ok, codec_ok, hostile_rejected },
        );
    } else {
        try out_w.print(
            "Corundum selftest: {s} (packet_filter_vm={}, rfc9669_roundtrip={}, hostile_stack_leak_rejected={})\n",
            .{ if (all_pass) "PASS" else "FAIL", pkt_ok, codec_ok, hostile_rejected },
        );
    }
    return if (all_pass) 0 else 1;
}

pub fn main(init: std.process.Init) !u8 {
    var out_buf: [4096]u8 = undefined;
    var err_buf: [2048]u8 = undefined;
    var stdout_w = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    var stderr_w = std.Io.File.stderr().writerStreaming(init.io, &err_buf);
    const out = &stdout_w.interface;
    const err = &stderr_w.interface;
    defer err.flush() catch {};

    var arg_it = try init.minimal.args.iterateAllocator(init.gpa);
    defer arg_it.deinit();
    var args_list = std.ArrayList([]const u8).empty;
    defer args_list.deinit(init.gpa);
    _ = arg_it.next(); // program name
    while (arg_it.next()) |arg| try args_list.append(init.gpa, arg);

    const status = dispatch(init.io, init.gpa, args_list.items, out, err) catch |e| {
        const reason = if (e == error.WriteFailed) "cannot write the output" else @errorName(e);
        err.print("corundum: {s}\n", .{reason}) catch {};
        return 1;
    };
    out.flush() catch {
        err.writeAll("corundum: cannot write the output\n") catch {};
        return 1;
    };
    return status;
}

/// Run one command line (without the program name) and return its exit status.
pub fn dispatch(io: std.Io, gpa: std.mem.Allocator, args: []const []const u8, out: *std.Io.Writer, err: *std.Io.Writer) !u8 {
    if (args.len == 0) {
        const prog = [_]ebpf.Insn{
            .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
            .{ .alu_imm = .{ .op = .add, .is_64 = true, .dst = .r0, .imm = 42 } },
            .exit,
        };

        // Compile-time verification proof
        ebpf.Verifier.comptimeVerify(&prog);

        try ebpf.Verifier.verify(&prog);
        try out.writeAll("Corundum: eBPF program verified successfully with 0 violations.\n");
        return 0;
    }

    const cmd = args[0];
    const sub_args = args[1..];
    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        try printHelp(out);
        return 0;
    }
    if (std.mem.eql(u8, cmd, "verify")) return cmdVerify(io, gpa, sub_args, out, err);
    if (std.mem.eql(u8, cmd, "assemble")) return cmdAssemble(io, gpa, sub_args, out, err);
    if (std.mem.eql(u8, cmd, "disasm")) return cmdDisasm(io, gpa, sub_args, out, err);
    if (std.mem.eql(u8, cmd, "run")) return cmdRun(io, gpa, sub_args, out, err);
    if (std.mem.eql(u8, cmd, "selftest")) return cmdSelftest(sub_args, out, err);
    try err.print("corundum: unknown subcommand '{s}' (run 'corundum help')\n", .{cmd});
    return 2;
}

// ============================================================================
// Unit, C-ABI, and Property-Based Soundness Tests
// ============================================================================

test {
    std.testing.refAllDecls(ebpf);
    std.testing.refAllDecls(assembler);
    std.testing.refAllDecls(vm);
    _ = @import("tests.zig");
}

test "comptime eBPF verification succeeds on safe DAG" {
    const valid_prog = [_]ebpf.Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .branch_imm = .{ .op = .jeq, .dst = .r0, .imm = 0, .off = 1 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 1 } },
        .exit,
    };

    ebpf.Verifier.comptimeVerify(&valid_prog);
    try ebpf.Verifier.verify(&valid_prog);
}

test "verifier detects uninitialized register read" {
    const bad_prog = [_]ebpf.Insn{
        .{ .alu_reg = .{ .op = .add, .is_64 = true, .dst = .r0, .src = .r7 } }, // r7 uninitialized!
        .exit,
    };

    const res = ebpf.Verifier.verify(&bad_prog);
    try std.testing.expectError(error.UninitializedRegisterRead, res);
}

test "verifier detects backward/cyclic jump violation" {
    const cycle_prog = [_]ebpf.Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .jump = .{ .off = -1 } }, // Backward jump!
        .exit,
    };

    const res = ebpf.Verifier.verify(&cycle_prog);
    try std.testing.expectError(error.CyclicJumpDetected, res);
}

test "verifier detects unaligned 64-bit memory load" {
    const unaligned_prog = [_]ebpf.Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .load = .{ .dst = .r2, .src = .r10, .off = -5, .size = 3 } }, // 8-byte load at off -5 is unaligned!
        .exit,
    };

    const res = ebpf.Verifier.verify(&unaligned_prog);
    try std.testing.expectError(error.UnalignedMemoryAccess, res);
}

test "C-ABI verify_bytecode, disassemble, and execute_bytecode end-to-end" {
    const prog = comptime assembler.Assembler.comptimeAssembleAndVerify(
        \\  r2 = *(u32 *)(r1 + 0)
        \\  r0 = r2
        \\  r0 += 10
        \\  exit
    );
    const bytes = comptime ebpf.comptimeEncodeBytes(&prog);

    try std.testing.expectEqual(@as(i32, 0), corundum_verify_slice(&prog, prog.len));
    try std.testing.expectEqual(@as(i32, 0), corundum_verify_bytecode(&bytes, bytes.len));

    // Single-instruction C-ABI disassembly
    var dis_buf: [64]u8 = undefined;
    const len1 = corundum_disassemble_instruction(bytes[0..8], &dis_buf, dis_buf.len);
    try std.testing.expectEqualStrings("r2 = *(u32 *)(r1 + 0)", dis_buf[0..len1]);

    // Full-program C-ABI disassembly
    var full_buf: [256]u8 = undefined;
    const full_len = corundum_disassemble_slice(&bytes, bytes.len, &full_buf, full_buf.len);
    try std.testing.expect(full_len > 0);
    try std.testing.expect(std.mem.indexOf(u8, full_buf[0..full_len], "r0 += 10") != null);

    // Execute raw bytecode via C-ABI with 4-byte little-endian ctx = 32
    const ctx = [_]u8{ 32, 0, 0, 0 };
    var r0_out: u64 = 0;
    try std.testing.expectEqual(@as(i32, 0), corundum_execute_bytecode(&bytes, bytes.len, &ctx, ctx.len, &r0_out));
    try std.testing.expectEqual(@as(u64, 42), r0_out);

    // Reject truncated raw bytecode
    try std.testing.expectEqual(@as(i32, -101), corundum_verify_bytecode(&bytes, bytes.len - 3));
}

test "property test: random valid DAGs round-trip codec/asm and preserve verifier-VM soundness" {
    var prng = std.Random.DefaultPrng.init(0xC020_D011_2026);
    const rng = prng.random();

    const ctx = [_]u8{
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00,
    };

    const alu_ops = [_]ebpf.AluOp{ .add, .sub, .mul, .or_op, .and_op, .xor_op, .lsh, .rsh, .arsh };
    const cmp_ops = [_]ebpf.JmpOp{ .jeq, .jne, .jgt, .jge, .jlt, .jle, .jsgt, .jslt, .jset };

    var prog_buf: [64]ebpf.Insn = undefined;
    var byte_buf: [1024]u8 = undefined;
    var dec_buf: [64]ebpf.Insn = undefined;
    var asm_text: [4096]u8 = undefined;
    var reasm_buf: [64]ebpf.Insn = undefined;

    for (0..150) |_| {
        var n: usize = 0;

        // Initialize R0, R2, R3, R6 and 16 bytes of stack deterministically
        prog_buf[n] = .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = rng.intRangeAtMost(i32, -1000, 1000) } };
        n += 1;
        prog_buf[n] = .{ .load = .{ .dst = .r2, .src = .r1, .off = @as(i16, rng.intRangeAtMost(u8, 0, 3)) * 4, .size = 2 } };
        n += 1;
        prog_buf[n] = .{ .ld_imm64 = .{ .dst = .r3, .imm = rng.int(i64) } };
        n += 1;
        prog_buf[n] = .{ .store_reg = .{ .dst = .r10, .src = .r2, .off = -8, .size = 3 } };
        n += 1;
        prog_buf[n] = .{ .store_imm = .{ .dst = .r10, .off = -16, .imm = rng.intRangeAtMost(i32, 1, 500), .size = 3 } };
        n += 1;
        prog_buf[n] = .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r6, .imm = rng.intRangeAtMost(i32, 1, 100) } };
        n += 1;

        const body_len = rng.intRangeAtMost(usize, 4, 16);
        const regs = [_]ebpf.Reg{ .r0, .r2, .r3, .r6 };

        for (0..body_len) |step_i| {
            const kind = rng.intRangeAtMost(u8, 0, 6);
            const dst = regs[rng.intRangeAtMost(usize, 0, regs.len - 1)];
            const src = regs[rng.intRangeAtMost(usize, 0, regs.len - 1)];

            if (kind <= 2) {
                const op = alu_ops[rng.intRangeAtMost(usize, 0, alu_ops.len - 1)];
                const is_64 = rng.boolean();
                const imm: i32 = if (op == .lsh or op == .rsh or op == .arsh)
                    rng.intRangeAtMost(i32, 0, if (is_64) 63 else 31)
                else
                    rng.intRangeAtMost(i32, -256, 256);
                prog_buf[n] = .{ .alu_imm = .{ .op = op, .is_64 = is_64, .dst = dst, .imm = imm } };
            } else if (kind == 3) {
                const op = alu_ops[rng.intRangeAtMost(usize, 0, 5)]; // non-shift reg ALU
                prog_buf[n] = .{ .alu_reg = .{ .op = op, .is_64 = rng.boolean(), .dst = dst, .src = src } };
            } else if (kind == 4) {
                const slot_off: i16 = if (rng.boolean()) -8 else -16;
                prog_buf[n] = .{ .load = .{ .dst = dst, .src = .r10, .off = slot_off, .size = 3 } };
            } else if (kind == 5) {
                const widths = [_]ebpf.BswapWidth{ .bits16, .bits32, .bits64 };
                const modes = [_]ebpf.BswapMode{ .to_le, .to_be, .swap };
                prog_buf[n] = .{ .bswap = .{
                    .dst = dst,
                    .mode = modes[rng.intRangeAtMost(usize, 0, 2)],
                    .width = widths[rng.intRangeAtMost(usize, 0, 2)],
                } };
            } else if (body_len - step_i >= 2) {
                // Forward conditional branch landing inside remaining body or at exit
                const max_off = body_len - step_i - 1;
                const off: i16 = @intCast(rng.intRangeAtMost(usize, 1, max_off));
                const op = cmp_ops[rng.intRangeAtMost(usize, 0, cmp_ops.len - 1)];
                if (rng.boolean()) {
                    prog_buf[n] = .{ .branch_imm = .{ .op = op, .dst = dst, .imm = rng.intRangeAtMost(i32, -10, 10), .off = off } };
                } else {
                    prog_buf[n] = .{ .branch32_reg = .{ .op = op, .dst = dst, .src = src, .off = off } };
                }
            } else {
                prog_buf[n] = .{ .alu_imm = .{ .op = .add, .is_64 = true, .dst = dst, .imm = rng.intRangeAtMost(i32, -32, 32) } };
            }
            n += 1;
        }

        prog_buf[n] = .exit;
        n += 1;
        const prog = prog_buf[0..n];

        // 1. RFC 9669 bytecode round-trip
        const blen = try ebpf.encodeBytes(prog, &byte_buf);
        const dlen = try ebpf.decodeBytes(byte_buf[0..blen], &dec_buf);
        try std.testing.expectEqual(prog.len, dlen);
        for (prog, 0..) |expected, idx| {
            try std.testing.expectEqual(expected, dec_buf[idx]);
        }

        // 2. Disassembly -> Assembly round-trip
        var text_pos: usize = 0;
        for (0..prog.len) |pc| {
            const line = try assembler.formatProgramInsn(prog, pc, asm_text[text_pos..]);
            text_pos += line.len;
            asm_text[text_pos] = '\n';
            text_pos += 1;
        }
        const rlen = try assembler.Assembler.assemble(asm_text[0..text_pos], &reasm_buf);
        try std.testing.expectEqual(prog.len, rlen);
        for (prog, 0..) |expected, idx| {
            try std.testing.expectEqual(expected, reasm_buf[idx]);
        }

        // 3. Verifier-VM Soundness: verified programs execute with zero runtime faults
        //    and respect static stack depth bound & constant-folded R0 when deduced.
        const result = try vm.Vm.executeVerified(prog, &ctx, .{
            .ctx_size = ctx.len,
            .require_proven_nonzero_div = true,
        }, .{});
        try std.testing.expect(result.exec.max_stack_used <= result.report.max_stack_depth);
        if (result.report.exit_r0_const) |folded| {
            try std.testing.expectEqual(@as(u64, @bitCast(folded)), result.exec.r0);
        }
    }
}

test "verifier catches partial stack init, branch-join stack leak, and self-xor division by zero" {
    // Only low 4 bytes initialized, reading 8 bytes must fail
    const partial_stack = comptime assembler.Assembler.comptimeAssemble(
        \\  *(u32 *)(r10 - 8) = 1
        \\  r0 = *(u64 *)(r10 - 8)
        \\  exit
    );
    try std.testing.expectError(error.UninitializedStackRead, ebpf.Verifier.verify(&partial_stack));

    // Both halves written (u32 at -8 and u32 at -4), reading u64 at -8 must succeed
    const full_stack = comptime assembler.Assembler.comptimeAssemble(
        \\  *(u32 *)(r10 - 8) = 1
        \\  *(u32 *)(r10 - 4) = 2
        \\  r0 = *(u64 *)(r10 - 8)
        \\  exit
    );
    try ebpf.Verifier.verify(&full_stack);
    const full_res = try vm.Vm.run(&full_stack, &.{}, .{});
    try std.testing.expectEqual(@as(u64, (@as(u64, 2) << 32) | 1), full_res.r0);

    // Stack slot written on only ONE arm of a diamond CFG -> uninitialized after join
    const branch_stack_leak = comptime assembler.Assembler.comptimeAssemble(
        \\  r2 = *(u32 *)(r1 + 0)
        \\  if r2 == 0 goto skip
        \\  *(u64 *)(r10 - 8) = r2
        \\skip:
        \\  r0 = *(u64 *)(r10 - 8)
        \\  exit
    );
    try std.testing.expectError(error.UninitializedStackRead, ebpf.Verifier.verify(&branch_stack_leak));

    // Unknown register XORed with itself is statically 0 -> division by zero detected
    const self_xor_div = comptime assembler.Assembler.comptimeAssemble(
        \\  r2 = *(u32 *)(r1 + 0)
        \\  r2 ^= r2
        \\  r0 = 100
        \\  r0 /= r2
        \\  exit
    );
    try std.testing.expectError(error.DivisionByZero, ebpf.Verifier.verify(&self_xor_div));
}

test "adversarial mutation suite: hostile injections are universally rejected" {
    var prng = std.Random.DefaultPrng.init(0xBAD_EBF_2026);
    const rng = prng.random();

    for (0..80) |i| {
        const mutation = i % 8;
        switch (mutation) {
            0 => {
                // Backward jump cycle
                const p = [_]ebpf.Insn{
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .{ .jump = .{ .off = -@as(i16, @intCast(rng.intRangeAtMost(u8, 0, 1))) } },
                    .exit,
                };
                try std.testing.expectError(error.CyclicJumpDetected, ebpf.Verifier.verify(&p));
            },
            1 => {
                // Read-only R10 overwrite via ld_imm64 or alu_imm
                const p = [_]ebpf.Insn{
                    .{ .ld_imm64 = .{ .dst = .r10, .imm = rng.int(i64) } },
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .exit,
                };
                try std.testing.expectError(error.ReadOnlyRegisterModified, ebpf.Verifier.verify(&p));
            },
            2 => {
                // Stack out-of-bounds below -512
                const bad_off: i16 = -520 - @as(i16, @intCast(rng.intRangeAtMost(u8, 0, 10))) * 8;
                const p = [_]ebpf.Insn{
                    .{ .store_imm = .{ .dst = .r10, .off = bad_off, .imm = 1, .size = 3 } },
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .exit,
                };
                try std.testing.expectError(error.StackOutOfBounds, ebpf.Verifier.verify(&p));
            },
            3 => {
                // Pointer multiplication prohibited
                const p = [_]ebpf.Insn{
                    .{ .alu_reg = .{ .op = .mov, .is_64 = true, .dst = .r2, .src = .r10 } },
                    .{ .alu_imm = .{ .op = .mul, .is_64 = true, .dst = .r2, .imm = 2 } },
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .exit,
                };
                try std.testing.expectError(error.InvalidPointerArithmetic, ebpf.Verifier.verify(&p));
            },
            4 => {
                // Out-of-bounds jump
                const p = [_]ebpf.Insn{
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .{ .jump = .{ .off = @intCast(rng.intRangeAtMost(u8, 2, 20)) } },
                    .exit,
                };
                try std.testing.expectError(error.JumpOutOfBounds, ebpf.Verifier.verify(&p));
            },
            5 => {
                // Out-of-range shift immediate
                const p = [_]ebpf.Insn{
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 1 } },
                    .{ .alu_imm = .{ .op = .rsh, .is_64 = true, .dst = .r0, .imm = rng.intRangeAtMost(i32, 64, 128) } },
                    .exit,
                };
                try std.testing.expectError(error.InvalidShiftAmount, ebpf.Verifier.verify(&p));
            },
            6 => {
                // Caller-saved register clobbered by helper call then read
                const p = [_]ebpf.Insn{
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r3, .imm = 7 } },
                    .{ .call = .{ .func_id = 5 } },
                    .{ .alu_reg = .{ .op = .add, .is_64 = true, .dst = .r0, .src = .r3 } },
                    .exit,
                };
                try std.testing.expectError(error.UninitializedRegisterRead, ebpf.Verifier.verify(&p));
            },
            else => {
                // Non-conditional opcode used inside branch_imm
                const p = [_]ebpf.Insn{
                    .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
                    .{ .branch_imm = .{ .op = .call, .dst = .r0, .imm = 0, .off = 1 } },
                    .exit,
                };
                try std.testing.expectError(error.InvalidOpcode, ebpf.Verifier.verify(&p));
            },
        }
    }
}
