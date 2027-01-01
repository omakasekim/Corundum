// Copyright (c) 2026 jk9576. All rights reserved.
// Corundum: Comptime-Verified eBPF Bytecode Assembler & CFG Verifier
// Licensed under the MIT License.

//! Regression, fuzz and command-line tests across the modules.

const std = @import("std");
const main = @import("main.zig");
const ebpf = main.ebpf;
const Assembler = main.assembler.Assembler;
const vm = main.vm;
const testing = std.testing;

fn asmBytes(source: []const u8, out: []u8) ![]u8 {
    var insns: [64]ebpf.Insn = undefined;
    const n = try Assembler.assemble(source, &insns);
    return out[0..try ebpf.encodeBytes(insns[0..n], out)];
}

test "strict division: a non-zero 64-bit value says nothing about its low half" {
    const strict: ebpf.VerifyOptions = .{ .ctx_size = 8, .require_proven_nonzero_div = true };
    const sources = [_][]const u8{
        // 32-bit OR with a constant whose low half is zero.
        \\  r2 = *(u32 *)(r1 + 0)
        \\  r3 = 0x100000000 ll
        \\  w2 |= w3
        \\  r0 = 7
        \\  r0 /= r2
        \\  exit
        ,
        // 32-bit equality with a register that is only known non-zero as 64 bits.
        \\  r2 = *(u32 *)(r1 + 0)
        \\  r3 = *(u64 *)(r1 + 0)
        \\  r0 = 7
        \\  if r3 == 0 goto out
        \\  if w2 != w3 goto out
        \\  r0 /= r2
        \\out:
        \\  exit
        ,
        \\  r2 = *(u32 *)(r1 + 0)
        \\  r3 = *(u64 *)(r1 + 0)
        \\  r0 = 7
        \\  if r3 == 0 goto out
        \\  if w3 == w2 goto divide
        \\  exit
        \\divide:
        \\  r0 /= r2
        \\out:
        \\  exit
        ,
    };
    for (sources) |source| {
        var insns: [16]ebpf.Insn = undefined;
        const n = try Assembler.assemble(source, &insns);
        try testing.expectError(error.DivisionByZero, ebpf.Verifier.analyze(insns[0..n], strict));
    }
    // The sound forms are still proved.
    var insns: [16]ebpf.Insn = undefined;
    const n = try Assembler.assemble(
        \\  r2 = *(u32 *)(r1 + 0)
        \\  w2 |= 1
        \\  r0 = 7
        \\  r0 /= r2
        \\  exit
    , &insns);
    try testing.expectEqual(1, (try ebpf.Verifier.analyze(insns[0..n], strict)).proved_nonzero_divs);
}

test "a 32-bit shift is judged by the low half of its amount" {
    const head = "r0 = 3\nr2 = {s} ll\n{s}\nexit\n";
    const cases = [_]struct { amount: []const u8, shift: []const u8, r0: ?u64 }{
        .{ .amount = "0x100000001", .shift = "w0 <<= w2", .r0 = 6 }, // w2 is 1
        .{ .amount = "-0xffffffff", .shift = "w0 >>= w2", .r0 = 1 }, // w2 is 1
        .{ .amount = "0x100000020", .shift = "w0 <<= w2", .r0 = null }, // w2 is 32
        .{ .amount = "-1", .shift = "w0 s>>= w2", .r0 = null },
        .{ .amount = "0x100000001", .shift = "r0 <<= r2", .r0 = null },
    };
    for (cases) |case| {
        var text: [128]u8 = undefined;
        const source = try std.fmt.bufPrint(&text, head, .{ case.amount, case.shift });
        var insns: [8]ebpf.Insn = undefined;
        const n = try Assembler.assemble(source, &insns);
        const res = vm.Vm.executeVerified(insns[0..n], &.{}, .{}, .{});
        if (case.r0) |expected| {
            try testing.expectEqual(expected, (try res).exec.r0);
        } else {
            try testing.expectError(error.InvalidShiftAmount, res);
        }
    }
}

test "division and modulo by zero follow RFC 9669 in the VM" {
    const cases = [_]struct { []const u8, u64 }{
        .{ "r0 /= r2", 0 },
        .{ "w0 /= w2", 0 },
        .{ "r0 %= r2", 0x1_0000_0007 },
        .{ "w0 %= w2", 7 },
    };
    for (cases) |case| {
        var text: [128]u8 = undefined;
        const source = try std.fmt.bufPrint(&text, "r2 = *(u32 *)(r1 + 0)\nr0 = 0x100000007 ll\n{s}\nexit\n", .{case[0]});
        var insns: [8]ebpf.Insn = undefined;
        const n = try Assembler.assemble(source, &insns);
        const res = try vm.Vm.executeVerified(insns[0..n], &.{ 0, 0, 0, 0 }, .{}, .{});
        try testing.expectEqual(case[1], res.exec.r0);
    }
}

test "numeric jump offsets count 8-byte slots, as in LLVM and the kernel" {
    var buf: [128]u8 = undefined;
    // llvm-mc encodes offset 3 here: over both slots of the wide load.
    const bytes = try asmBytes("if r1 == 0 goto +3\nr0 = 5 ll\nexit\nexit\n", &buf);
    try testing.expectEqualSlices(u8, &.{ 0x15, 0x01, 0x03, 0, 0, 0, 0, 0 }, bytes[0..8]);
    var text: [128]u8 = undefined;
    const len = main.corundum_disassemble_slice(bytes.ptr, bytes.len, &text, text.len);
    try testing.expectEqualStrings("if r1 == 0 goto +3\nr0 = 0x5 ll\nexit\nexit", text[0..len]);
    try testing.expectError(error.OffsetOutOfRange, asmBytes("goto +1\nr0 = 5 ll\nexit\n", &buf));
    // Hexadecimal offsets, as llvm-objdump prints them.
    try testing.expectEqual(3, (try asmBytes("goto +0x3\nr0 = 5 ll\nexit\nexit\n", &buf))[2]);
}

test "bytecode survives decode, disassembly, assembly and encoding unchanged" {
    var prng = std.Random.DefaultPrng.init(0x5107);
    const rng = prng.random();
    for (0..2000) |_| {
        var insns: [40]ebpf.Insn = undefined;
        const n = rng.intRangeAtMost(usize, 1, insns.len);
        for (insns[0..n]) |*insn| insn.* = switch (rng.uintLessThan(u8, 5)) {
            0 => .{ .ld_imm64 = .{ .dst = .r3, .imm = rng.int(i64) } },
            1 => .{ .jump = .{ .off = 0 } },
            2 => .{ .branch32_imm = .{ .op = .jslt, .dst = .r2, .imm = rng.int(i32), .off = 0 } },
            3 => .{ .store_reg = .{ .dst = .r10, .src = .r4, .off = rng.int(i16), .size = rng.int(u2) } },
            else => .exit,
        };
        var bytes: [640]u8 = undefined;
        const len = try ebpf.encodeBytes(insns[0..n], &bytes);
        // Random slot offsets, before the start and past the end included.
        var slot: usize = 0;
        for (insns[0..n]) |insn| {
            if (insn.jumpOffset() != null) std.mem.writeInt(i16, bytes[slot * 8 + 2 ..][0..2], rng.intRangeAtMost(i16, -100, 100), .little);
            slot += insn.slotCount();
        }
        var decoded: [40]ebpf.Insn = undefined;
        const count = ebpf.decodeBytes(bytes[0..len], &decoded) catch |e| {
            try testing.expectEqual(error.JumpIntoWideInstruction, e);
            continue;
        };
        var again: [640]u8 = undefined;
        try testing.expectEqual(len, try ebpf.encodeBytes(decoded[0..count], &again));
        try testing.expectEqualSlices(u8, bytes[0..len], again[0..len]);
        var text: [4096]u8 = undefined;
        const text_len = main.corundum_disassemble_slice(&bytes, len, &text, text.len);
        try testing.expect(text_len > 0);
        try testing.expectEqualSlices(u8, bytes[0..len], try asmBytes(text[0..text_len], &again));
    }
}

test "operands: extreme offsets, octal numbers and 32-bit register loads and stores" {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.OffsetOutOfRange, asmBytes("r0 = *(u8 *)(r1 - 0x80000000)", &buf));
    try testing.expectError(error.OffsetOutOfRange, asmBytes("r0 = *(u8 *)(r1 - -2147483648)", &buf));
    try testing.expectEqual(8, (try asmBytes("r0 = 010", &buf))[4]);
    try testing.expectError(error.InvalidImmediate, asmBytes("r0 = 09", &buf));
    try testing.expectError(error.InvalidImmediate, asmBytes("r0 = 1_0", &buf));
    try testing.expectError(error.UnknownMnemonic, asmBytes("r01 = 5", &buf));
    // Bytes from llvm-mc -triple bpfel -mcpu=v3.
    try testing.expectEqualSlices(u8, &.{ 0x61, 0x12, 0, 0, 0, 0, 0, 0 }, try asmBytes("w2 = *(u32 *)(r1 + 0)", &buf));
    try testing.expectEqualSlices(u8, &.{ 0x73, 0x2a, 0xfc, 0xff, 0, 0, 0, 0 }, try asmBytes("*(u8 *)(r10 - 4) = w2", &buf));
    try testing.expectError(error.MismatchedRegisterWidth, asmBytes("w2 = *(u64 *)(r1 + 0)", &buf));
    try testing.expectError(error.MismatchedRegisterWidth, asmBytes("*(u64 *)(r10 - 8) = w2", &buf));
}

test "a context size beyond the signed range is only a large bound" {
    var insns: [4]ebpf.Insn = undefined;
    const n = try Assembler.assemble("r0 = *(u8 *)(r1 + 0)\nexit", &insns);
    _ = try ebpf.Verifier.analyze(insns[0..n], .{ .ctx_size = std.math.maxInt(usize) });
}

test "assembler accepts or rejects arbitrary text without crashing" {
    const pieces = [_][]const u8{
        "r0",                  "r10", "w3", "=",  "+=",   "s>>=", "*(u8 *)", "*(u64 *)", "(r1", "(r10 - 8)", "-",  "+",  "0x80000000", "-0x80000000", "0x",
        "9223372036854775808", "-1",  "ll", "if", "goto", "exit", "\n",      ":",        "a:",  "a",         "==", "s<", "be16",       "bswap64",     "call",
        "7",                   ")",   "(",  ";",  "//",   "*",    "\x00",    "\xff",     "_",   "",
    };
    var prng = std.Random.DefaultPrng.init(0xfa57);
    const rng = prng.random();
    for (0..40_000) |_| {
        var text: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&text);
        for (0..rng.uintLessThan(usize, 14)) |_| {
            w.writeAll(pieces[rng.uintLessThan(usize, pieces.len)]) catch break;
            if (rng.uintLessThan(u8, 4) != 0) w.writeByte(' ') catch break;
        }
        var insns: [16]ebpf.Insn = undefined;
        if (Assembler.assemble(w.buffered(), &insns)) |n| {
            _ = ebpf.Verifier.diagnose(insns[0..n], .{});
        } else |_| {}
    }
}

fn randomReg(rng: std.Random) ebpf.Reg {
    return @fromBackingInt(@intCast(if (rng.uintLessThan(u8, 12) == 0) 10 else rng.uintLessThan(u8, 5)));
}

fn randomImm(rng: std.Random) i32 {
    const values = [_]i32{ 0, 1, -1, 8, -8, 31, 32, 63, 64, std.math.minInt(i32), std.math.maxInt(i32) };
    return values[rng.uintLessThan(usize, values.len)];
}

/// Any instruction, biased towards what the verifier has to reason about.
fn randomInsn(rng: std.Random, left: usize) ebpf.Insn {
    const dst = randomReg(rng);
    const src = randomReg(rng);
    const off: i16 = @intCast(rng.uintAtMost(usize, @min(left, 6)));
    const conds = [_]ebpf.JmpOp{ .jeq, .jgt, .jge, .jset, .jne, .jsgt, .jsge, .jlt, .jle, .jslt, .jsle };
    const cond = conds[rng.uintLessThan(usize, conds.len)];
    return switch (rng.uintLessThan(u8, 12)) {
        0, 1 => .{ .alu_imm = .{ .op = @fromBackingInt(@intCast(rng.uintLessThan(u8, 13))), .is_64 = rng.boolean(), .dst = dst, .imm = randomImm(rng) } },
        2, 3 => .{ .alu_reg = .{ .op = @fromBackingInt(@intCast(rng.uintLessThan(u8, 13))), .is_64 = rng.boolean(), .dst = dst, .src = src } },
        4 => .{ .alu_reg = .{ .op = if (rng.boolean()) .div else .mod, .is_64 = true, .dst = dst, .src = src } },
        5 => .{ .load = .{ .dst = dst, .src = if (rng.boolean()) .r1 else .r10, .off = rng.intRangeAtMost(i16, -4, 4) * 4, .size = rng.int(u2) } },
        6 => .{ .store_reg = .{ .dst = if (rng.uintLessThan(u8, 4) == 0) dst else .r10, .src = src, .off = rng.intRangeAtMost(i16, -4, 0) * 4, .size = rng.int(u2) } },
        7 => .{ .ld_imm64 = .{ .dst = dst, .imm = @as(i64, randomImm(rng)) << rng.int(u6) } },
        8 => .{ .branch_imm = .{ .op = cond, .dst = dst, .imm = randomImm(rng), .off = off } },
        9 => .{ .branch_reg = .{ .op = cond, .dst = dst, .src = src, .off = off } },
        10 => .{ .branch32_imm = .{ .op = cond, .dst = dst, .imm = randomImm(rng), .off = off } },
        else => .{ .branch32_reg = .{ .op = cond, .dst = dst, .src = src, .off = off } },
    };
}

/// Stops when a divisor is zero, which --strict-div promises never happens.
fn divisorIsZero(insns: []const ebpf.Insn, ctx: []const u8) !bool {
    // Replace every register division by "divisor == 0 -> read outside the context".
    var out: [128]ebpf.Insn = undefined;
    var at: [65]usize = undefined;
    var n: usize = 0;
    for (insns, 0..) |insn, i| {
        at[i] = n;
        n += if (insn == .alu_reg and (insn.alu_reg.op == .div or insn.alu_reg.op == .mod)) 3 else 1;
    }
    at[insns.len] = n;
    if (n > out.len) return false;
    for (insns, 0..) |insn, i| {
        const p = at[i];
        if (at[i + 1] - p == 3) {
            const a = insn.alu_reg;
            out[p] = if (a.is_64)
                .{ .branch_imm = .{ .op = .jne, .dst = a.src, .imm = 0, .off = 1 } }
            else
                .{ .branch32_imm = .{ .op = .jne, .dst = a.src, .imm = 0, .off = 1 } };
            out[p + 1] = .{ .load = .{ .dst = .r0, .src = .r10, .off = 0, .size = 0 } };
            out[p + 2] = insn;
        } else if (insn.jumpOffset()) |off| {
            const target = i + 1 + @as(usize, @intCast(off));
            out[p] = insn.withJumpOffset(@intCast(at[target] - (p + 1)));
        } else out[p] = insn;
    }
    _ = vm.Vm.run(out[0..n], ctx, .{}) catch |e| switch (e) {
        error.MemoryOutOfBounds => return true,
        else => return e,
    };
    return false;
}

test "fuzz: programs the verifier accepts never fault and never divide by zero" {
    var prng = std.Random.DefaultPrng.init(0x50e7d);
    const rng = prng.random();
    var accepted: usize = 0;
    var divisions: usize = 0;
    for (0..300_000) |_| {
        var insns: [24]ebpf.Insn = undefined;
        // Give the registers values, so that more programs are accepted.
        insns[0] = .{ .alu_reg = .{ .op = .mov, .is_64 = true, .dst = .r4, .src = if (rng.boolean()) .r1 else .r10 } };
        insns[1] = .{ .load = .{ .dst = .r0, .src = .r1, .off = 0, .size = rng.int(u2) } };
        insns[2] = .{ .load = .{ .dst = .r2, .src = .r1, .off = 8, .size = rng.int(u2) } };
        insns[3] = .{ .ld_imm64 = .{ .dst = .r3, .imm = @as(i64, randomImm(rng)) << rng.int(u6) } };
        const n = rng.intRangeAtMost(usize, 6, insns.len);
        for (insns[4 .. n - 1], 4..) |*insn, i| insn.* = randomInsn(rng, n - 2 - i);
        insns[n - 1] = .exit;
        const report = ebpf.Verifier.analyze(insns[0..n], .{ .ctx_size = 16, .require_proven_nonzero_div = true }) catch continue;
        accepted += 1;
        divisions += report.proved_nonzero_divs;
        for (0..4) |_| {
            var ctx: [16]u8 align(8) = @splat(0);
            for (&ctx) |*b| {
                if (rng.uintLessThan(u8, 3) == 0) b.* = rng.int(u8);
            }
            const res = try vm.Vm.run(insns[0..n], &ctx, .{});
            try testing.expect(res.max_stack_used <= report.max_stack_depth);
            if (report.exit_r0_const) |folded| try testing.expectEqual(@as(u64, @bitCast(folded)), res.r0);
            try testing.expect(!try divisorIsZero(insns[0..n], &ctx));
        }
    }
    try testing.expect(accepted > 1000 and divisions > 100);
}

test "fuzz: decoder, verifier and VM survive arbitrary bytecode" {
    var prng = std.Random.DefaultPrng.init(0xdec0de);
    const rng = prng.random();
    const opcodes = [_]u8{ 0x18, 0x61, 0x79, 0x62, 0x7b, 0x07, 0x0f, 0xb7, 0xbf, 0x3f, 0x85, 0x95, 0x05, 0x15, 0x1d, 0x26, 0xd4, 0xdc, 0xd7, 0x00 };
    for (0..100_000) |_| {
        var bytes: [96]u8 = undefined;
        rng.bytes(&bytes);
        var slot: usize = 0;
        while (slot < bytes.len) : (slot += 8) {
            if (rng.uintLessThan(u8, 8) == 0) continue;
            bytes[slot] = opcodes[rng.uintLessThan(usize, opcodes.len)];
            bytes[slot + 1] = if (rng.boolean()) rng.uintLessThan(u8, 11) else 0;
            bytes[slot + 2] = rng.uintLessThan(u8, 12);
            bytes[slot + 3] = 0;
            if (rng.boolean()) @memset(bytes[slot + 4 ..][0..4], 0);
        }
        const len = rng.uintAtMost(usize, bytes.len);
        var r0: u64 = 0;
        _ = main.corundum_verify_bytecode(&bytes, len);
        const code = main.corundum_execute_bytecode(&bytes, len, &bytes, 16, &r0);
        // -201..-203 are memory and program counter faults of the VM.
        try testing.expect(code > -200 or code == -204);
        var text: [64]u8 = undefined;
        _ = main.corundum_disassemble_slice(&bytes, len, &text, rng.uintAtMost(usize, text.len));
    }
}

const Cli = struct {
    tmp: testing.TmpDir,
    out: std.Io.Writer.Allocating,
    err: std.Io.Writer.Allocating,

    fn init() Cli {
        return .{ .tmp = testing.tmpDir(.{}), .out = .init(testing.allocator), .err = .init(testing.allocator) };
    }

    fn deinit(self: *Cli) void {
        self.out.deinit();
        self.err.deinit();
        self.tmp.cleanup();
    }

    fn path(self: *Cli, buf: []u8, name: []const u8) ![]const u8 {
        return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ self.tmp.sub_path, name });
    }

    fn run(self: *Cli, args: []const []const u8) !u8 {
        self.out.clearRetainingCapacity();
        self.err.clearRetainingCapacity();
        return main.dispatch(testing.io, testing.allocator, args, &self.out.writer, &self.err.writer);
    }
};

test "assemble keeps its source and reports an unwritable output" {
    var cli = Cli.init();
    defer cli.deinit();
    const source = "r0 = 0\nexit\n";
    try cli.tmp.dir.writeFile(testing.io, .{ .sub_path = "a.s", .data = source });
    try cli.tmp.dir.hardLink("a.s", cli.tmp.dir, "alias.bin", testing.io, .{});
    var bufs: [4][128]u8 = undefined;
    const src = try cli.path(&bufs[0], "a.s");
    try testing.expectEqual(1, try cli.run(&.{ "assemble", src, "-o", src }));
    try testing.expectEqual(1, try cli.run(&.{ "assemble", src, "-o", try cli.path(&bufs[1], "alias.bin") }));
    var got: [64]u8 = undefined;
    try testing.expectEqualStrings(source, try cli.tmp.dir.readFile(testing.io, "a.s", &got));
    try testing.expectEqual(1, try cli.run(&.{ "assemble", src, "-o", try cli.path(&bufs[2], "missing/a.bin") }));
    try testing.expect(std.mem.find(u8, cli.err.written(), "cannot write") != null);
    const bin = try cli.path(&bufs[3], "a.bin");
    try testing.expectEqual(0, try cli.run(&.{ "assemble", src, "-o", bin }));
    try testing.expectEqual(0, try cli.run(&.{ "assemble", src, "-o", bin }));
    try testing.expectEqual(0, try cli.run(&.{ "run", bin, "--raw", "--json" }));
}

test "unknown options are named, not opened as files" {
    var cli = Cli.init();
    defer cli.deinit();
    for ([_][]const u8{ "verify", "assemble", "disasm", "run", "selftest" }) |cmd| {
        try testing.expectEqual(2, try cli.run(&.{ cmd, "--strictdiv" }));
        try testing.expect(std.mem.find(u8, cli.err.written(), "unknown option '--strictdiv'") != null);
    }
}

fn runFiles(gpa: std.mem.Allocator, args: []const []const u8) !void {
    var buf: [1024]u8 = undefined;
    var out: std.Io.Writer.Discarding = .init(&buf);
    var err: std.Io.Writer.Discarding = .init(&.{});
    try testing.expectEqual(0, try main.dispatch(testing.io, gpa, args, &out.writer, &err.writer));
}

test "commands free everything and pass on every failed allocation" {
    var cli = Cli.init();
    defer cli.deinit();
    try cli.tmp.dir.writeFile(testing.io, .{ .sub_path = "a.s", .data = "r0 = *(u8 *)(r1 + 0)\nexit\n" });
    var bufs: [2][128]u8 = undefined;
    const src = try cli.path(&bufs[0], "a.s");
    const bin = try cli.path(&bufs[1], "a.bin");
    const runs = [_][]const []const u8{
        &.{ "assemble", src, "-o", bin, "--verify", "--hex" },
        &.{ "verify", src, "--ctx-size", "1" },
        &.{ "disasm", bin },
        &.{ "run", src, "--ctx-hex", "2a" },
    };
    for (runs) |args| try testing.checkAllAllocationFailures(testing.allocator, runFiles, .{args});
}
