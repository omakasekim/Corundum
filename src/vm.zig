// Copyright (c) 2026 jk9576. All rights reserved.
// Corundum: Comptime-Verified eBPF Bytecode Assembler & CFG Verifier
// Licensed under the MIT License.

const std = @import("std");
const ebpf = @import("ebpf.zig");

pub const ctx_vbase: u64 = 0x0001_0000_0000_0000;
pub const stack_vbase: u64 = 0x0002_0000_0000_0000;
pub const stack_vtop: u64 = stack_vbase + ebpf.stack_size;

pub const VmError = error{
    StepLimitExceeded,
    DivisionByZero,
    MemoryOutOfBounds,
    UnalignedAccess,
    ReadOnlyMemoryWrite,
    InvalidProgramCounter,
    InvalidRegister,
    InvalidInstruction,
    UnsupportedHelper,
};

pub const HelperFn = *const fn (
    func_id: i32,
    r1: u64,
    r2: u64,
    r3: u64,
    r4: u64,
    r5: u64,
    user_ctx: ?*anyopaque,
) VmError!u64;

pub const VmOptions = struct {
    max_steps: usize = 100_000,
    allow_ctx_write: bool = false,
    helper_fn: ?HelperFn = null,
    helper_ctx: ?*anyopaque = null,
    /// Deterministic seed used by built-in mock helper `bpf_get_prandom_u32` (func_id 7).
    prng_seed: u64 = 0x9e37_79b9_7f4a_7c15,
};

pub const ExecResult = struct {
    r0: u64,
    steps: usize,
    max_stack_used: u16,
    helper_calls: usize,
};

pub const VerifiedExecResult = struct {
    report: ebpf.VerifyReport,
    exec: ExecResult,
};

pub const Vm = struct {
    fn readLittle(slice: []const u8, size: u2) u64 {
        return switch (size) {
            0 => slice[0],
            1 => std.mem.readInt(u16, slice[0..2], .little),
            2 => std.mem.readInt(u32, slice[0..4], .little),
            3 => std.mem.readInt(u64, slice[0..8], .little),
        };
    }

    fn writeLittle(slice: []u8, size: u2, val: u64) void {
        switch (size) {
            0 => slice[0] = @truncate(val),
            1 => std.mem.writeInt(u16, slice[0..2], @truncate(val), .little),
            2 => std.mem.writeInt(u32, slice[0..4], @truncate(val), .little),
            3 => std.mem.writeInt(u64, slice[0..8], val, .little),
        }
    }

    fn loadMem(
        addr: u64,
        size: u2,
        stack: *const [ebpf.stack_size]u8,
        ctx: []const u8,
        max_stack_used: *u16,
    ) VmError!u64 {
        const len: u64 = ebpf.memSizeBytes(size);
        if ((addr % len) != 0) return error.UnalignedAccess;

        if (addr >= stack_vbase and addr < stack_vtop) {
            const rel = addr - stack_vbase;
            if (rel + len > ebpf.stack_size) return error.MemoryOutOfBounds;
            const depth: u16 = @intCast(ebpf.stack_size - rel);
            if (depth > max_stack_used.*) max_stack_used.* = depth;
            return readLittle(stack[@intCast(rel)..], size);
        }

        if (addr >= ctx_vbase) {
            const rel = addr - ctx_vbase;
            if (rel + len > ctx.len) return error.MemoryOutOfBounds;
            return readLittle(ctx[@intCast(rel)..], size);
        }

        return error.MemoryOutOfBounds;
    }

    fn storeMem(
        addr: u64,
        size: u2,
        val: u64,
        stack: *[ebpf.stack_size]u8,
        ctx_mut: ?[]u8,
        allow_ctx_write: bool,
        max_stack_used: *u16,
    ) VmError!void {
        const len: u64 = ebpf.memSizeBytes(size);
        if ((addr % len) != 0) return error.UnalignedAccess;

        if (addr >= stack_vbase and addr < stack_vtop) {
            const rel = addr - stack_vbase;
            if (rel + len > ebpf.stack_size) return error.MemoryOutOfBounds;
            const depth: u16 = @intCast(ebpf.stack_size - rel);
            if (depth > max_stack_used.*) max_stack_used.* = depth;
            writeLittle(stack[@intCast(rel)..], size, val);
            return;
        }

        if (addr >= ctx_vbase) {
            if (!allow_ctx_write) return error.ReadOnlyMemoryWrite;
            const buf = ctx_mut orelse return error.ReadOnlyMemoryWrite;
            const rel = addr - ctx_vbase;
            if (rel + len > buf.len) return error.MemoryOutOfBounds;
            writeLittle(buf[@intCast(rel)..], size, val);
            return;
        }

        return error.MemoryOutOfBounds;
    }

    fn defaultHelper(func_id: i32, step_count: usize, prng_state: *u64) VmError!u64 {
        return switch (func_id) {
            // bpf_ktime_get_ns: deterministic monotonic simulated clock
            5 => 1_000_000_000 + @as(u64, @intCast(step_count)) * 100,
            // bpf_get_prandom_u32: deterministic SplitMix64 step truncated to u32
            7 => blk: {
                prng_state.* +%= 0x9e37_79b9_7f4a_7c15;
                var z = prng_state.*;
                z = (z ^ (z >> 30)) *% 0xbf58_476d_1ce4_e5b9;
                z = (z ^ (z >> 27)) *% 0x94d0_49bb_1331_11eb;
                z = z ^ (z >> 31);
                break :blk @as(u32, @truncate(z));
            },
            // bpf_get_smp_processor_id
            8 => 0,
            // bpf_get_current_pid_tgid
            14 => (@as(u64, 1000) << 32) | 1000,
            // bpf_get_current_uid_gid
            15 => 0,
            else => error.UnsupportedHelper,
        };
    }

    /// RFC 9669 section 4.1: dividing by zero gives 0, the remainder is the dividend.
    fn execAlu(op: ebpf.AluOp, is_64: bool, lhs: u64, rhs: u64) VmError!u64 {
        if (is_64) {
            return switch (op) {
                .add => lhs +% rhs,
                .sub => lhs -% rhs,
                .mul => lhs *% rhs,
                .div => if (rhs == 0) 0 else lhs / rhs,
                .mod => if (rhs == 0) lhs else lhs % rhs,
                .or_op => lhs | rhs,
                .and_op => lhs & rhs,
                .xor_op => lhs ^ rhs,
                .lsh => lhs << @as(u6, @truncate(rhs)),
                .rsh => lhs >> @as(u6, @truncate(rhs)),
                .arsh => @bitCast(@as(i64, @bitCast(lhs)) >> @as(u6, @truncate(rhs))),
                .neg => @bitCast(-%@as(i64, @bitCast(lhs))),
                .mov => rhs,
                .endian => error.InvalidInstruction,
            };
        } else {
            const l32: u32 = @truncate(lhs);
            const r32: u32 = @truncate(rhs);
            const res32: u32 = switch (op) {
                .add => l32 +% r32,
                .sub => l32 -% r32,
                .mul => l32 *% r32,
                .div => if (r32 == 0) 0 else l32 / r32,
                .mod => if (r32 == 0) l32 else l32 % r32,
                .or_op => l32 | r32,
                .and_op => l32 & r32,
                .xor_op => l32 ^ r32,
                .lsh => l32 << @as(u5, @truncate(r32)),
                .rsh => l32 >> @as(u5, @truncate(r32)),
                .arsh => @bitCast(@as(i32, @bitCast(l32)) >> @as(u5, @truncate(r32))),
                .neg => @bitCast(-%@as(i32, @bitCast(l32))),
                .mov => r32,
                .endian => return error.InvalidInstruction,
            };
            return @as(u64, res32);
        }
    }

    /// Execute an eBPF program against a read-only context buffer using isolated synthetic addressing.
    pub fn run(insns: []const ebpf.Insn, ctx: []const u8, options: VmOptions) VmError!ExecResult {
        return runInternal(insns, ctx, null, options);
    }

    /// Execute an eBPF program against a writable context buffer (when `options.allow_ctx_write == true`).
    pub fn runMut(insns: []const ebpf.Insn, ctx: []u8, options: VmOptions) VmError!ExecResult {
        return runInternal(insns, ctx, ctx, options);
    }

    fn runInternal(
        insns: []const ebpf.Insn,
        ctx: []const u8,
        ctx_mut: ?[]u8,
        options: VmOptions,
    ) VmError!ExecResult {
        if (insns.len == 0) return error.InvalidProgramCounter;

        var regs: [11]u64 = @splat(0);
        regs[1] = ctx_vbase;
        regs[10] = stack_vtop;

        var stack: [ebpf.stack_size]u8 = @splat(0);
        var pc: usize = 0;
        var steps: usize = 0;
        var helper_calls: usize = 0;
        var max_stack_used: u16 = 0;
        var prng_state = options.prng_seed;

        while (pc < insns.len) {
            if (steps >= options.max_steps) return error.StepLimitExceeded;
            steps += 1;

            const insn = insns[pc];
            switch (insn) {
                .exit => {
                    return .{
                        .r0 = regs[0],
                        .steps = steps,
                        .max_stack_used = max_stack_used,
                        .helper_calls = helper_calls,
                    };
                },
                .ld_imm64 => |ld| {
                    if (!ld.dst.isValid() or ld.dst.isReadOnly()) return error.InvalidRegister;
                    regs[ld.dst.index()] = @bitCast(ld.imm);
                    pc += 1;
                },
                .bswap => |bs| {
                    if (!bs.dst.isValid() or bs.dst.isReadOnly()) return error.InvalidRegister;
                    regs[bs.dst.index()] = ebpf.applyBswap(regs[bs.dst.index()], bs.mode, bs.width);
                    pc += 1;
                },
                .alu_imm => |a| {
                    if (!a.dst.isValid() or a.dst.isReadOnly()) return error.InvalidRegister;
                    if (a.op == .endian) {
                        const width: ebpf.BswapWidth = switch (a.imm) {
                            16 => .bits16,
                            32 => .bits32,
                            64 => .bits64,
                            else => return error.InvalidInstruction,
                        };
                        const mode: ebpf.BswapMode = if (a.is_64) .swap else .to_le;
                        regs[a.dst.index()] = ebpf.applyBswap(regs[a.dst.index()], mode, width);
                    } else {
                        const rhs: u64 = @bitCast(@as(i64, a.imm));
                        regs[a.dst.index()] = try execAlu(a.op, a.is_64, regs[a.dst.index()], rhs);
                    }
                    pc += 1;
                },
                .alu_reg => |a| {
                    if (!a.dst.isValid() or !a.src.isValid() or a.dst.isReadOnly()) return error.InvalidRegister;
                    regs[a.dst.index()] = try execAlu(a.op, a.is_64, regs[a.dst.index()], regs[a.src.index()]);
                    pc += 1;
                },
                .load => |l| {
                    if (!l.dst.isValid() or !l.src.isValid() or l.dst.isReadOnly()) return error.InvalidRegister;
                    const addr = regs[l.src.index()] +% @as(u64, @bitCast(@as(i64, l.off)));
                    regs[l.dst.index()] = try loadMem(addr, l.size, &stack, ctx, &max_stack_used);
                    pc += 1;
                },
                .store_imm => |s| {
                    if (!s.dst.isValid()) return error.InvalidRegister;
                    const addr = regs[s.dst.index()] +% @as(u64, @bitCast(@as(i64, s.off)));
                    const val: u64 = @bitCast(@as(i64, s.imm));
                    try storeMem(addr, s.size, val, &stack, ctx_mut, options.allow_ctx_write, &max_stack_used);
                    pc += 1;
                },
                .store_reg => |s| {
                    if (!s.dst.isValid() or !s.src.isValid()) return error.InvalidRegister;
                    const addr = regs[s.dst.index()] +% @as(u64, @bitCast(@as(i64, s.off)));
                    try storeMem(addr, s.size, regs[s.src.index()], &stack, ctx_mut, options.allow_ctx_write, &max_stack_used);
                    pc += 1;
                },
                .jump => |j| {
                    const next_i: i64 = @as(i64, @intCast(pc)) + 1 + @as(i64, j.off);
                    if (next_i < 0 or next_i >= @as(i64, @intCast(insns.len))) return error.InvalidProgramCounter;
                    pc = @intCast(next_i);
                },
                .branch_imm, .branch32_imm => |b| {
                    if (!b.dst.isValid()) return error.InvalidRegister;
                    const is_32 = (insn == .branch32_imm);
                    const rhs: u64 = @bitCast(@as(i64, b.imm));
                    if (ebpf.evalBranchCond(b.op, is_32, regs[b.dst.index()], rhs)) {
                        const next_i: i64 = @as(i64, @intCast(pc)) + 1 + @as(i64, b.off);
                        if (next_i < 0 or next_i >= @as(i64, @intCast(insns.len))) return error.InvalidProgramCounter;
                        pc = @intCast(next_i);
                    } else {
                        pc += 1;
                    }
                },
                .branch_reg, .branch32_reg => |b| {
                    if (!b.dst.isValid() or !b.src.isValid()) return error.InvalidRegister;
                    const is_32 = (insn == .branch32_reg);
                    if (ebpf.evalBranchCond(b.op, is_32, regs[b.dst.index()], regs[b.src.index()])) {
                        const next_i: i64 = @as(i64, @intCast(pc)) + 1 + @as(i64, b.off);
                        if (next_i < 0 or next_i >= @as(i64, @intCast(insns.len))) return error.InvalidProgramCounter;
                        pc = @intCast(next_i);
                    } else {
                        pc += 1;
                    }
                },
                .call => |c| {
                    helper_calls += 1;
                    const ret = if (options.helper_fn) |cb|
                        try cb(c.func_id, regs[1], regs[2], regs[3], regs[4], regs[5], options.helper_ctx)
                    else
                        try defaultHelper(c.func_id, steps, &prng_state);
                    regs[0] = ret;
                    regs[1] = 0;
                    regs[2] = 0;
                    regs[3] = 0;
                    regs[4] = 0;
                    regs[5] = 0;
                    pc += 1;
                },
            }
        }

        return error.InvalidProgramCounter;
    }

    /// Formally verify `insns` against `ctx.len` and execute them on the VM.
    pub fn executeVerified(
        insns: []const ebpf.Insn,
        ctx: []const u8,
        verify_opts: ebpf.VerifyOptions,
        vm_opts: VmOptions,
    ) (ebpf.VerifierError || VmError)!VerifiedExecResult {
        var opts = verify_opts;
        if (opts.ctx_size == null) opts.ctx_size = ctx.len;
        const report = try ebpf.Verifier.analyze(insns, opts);
        const exec = try run(insns, ctx, vm_opts);
        return .{ .report = report, .exec = exec };
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

const assembler = @import("asm.zig");

test "VM executes comptime-assembled packet header parser with stack & endianness" {
    // Parse big-endian u16 protocol at ctx[0..2] and big-endian u32 length at ctx[4..8].
    // Return length + 100 if proto == 0x0800 (IPv4), else return 0.
    const src =
        \\  r2 = *(u16 *)(r1 + 0)
        \\  r2 = be16 r2
        \\  if r2 != 0x0800 goto drop
        \\  r3 = *(u32 *)(r1 + 4)
        \\  r3 = be32 r3
        \\  *(u64 *)(r10 - 8) = r3
        \\  r0 = *(u64 *)(r10 - 8)
        \\  r0 += 100
        \\  exit
        \\drop:
        \\  r0 = 0
        \\  exit
    ;

    const prog = comptime assembler.Assembler.comptimeAssembleAndVerify(src);

    // Big-endian proto=0x0800, pad=0x0000, big-endian len=1500 (0x000005dc)
    const ipv4_pkt = [_]u8{ 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc };
    const res_ok = try Vm.executeVerified(&prog, &ipv4_pkt, .{}, .{});
    try std.testing.expectEqual(@as(u64, 1600), res_ok.exec.r0);
    try std.testing.expectEqual(@as(u16, 8), res_ok.exec.max_stack_used);

    // Non-IPv4 (ARP 0x0806) -> drop (0)
    const arp_pkt = [_]u8{ 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40 };
    const res_drop = try Vm.executeVerified(&prog, &arp_pkt, .{}, .{});
    try std.testing.expectEqual(@as(u64, 0), res_drop.exec.r0);
}

test "VM respects ALU32 zero-extension, signed arithmetic right shift, and custom helpers" {
    const src =
        \\  r0 = 0xffffffff12345678 ll
        \\  w0 += 0
        \\  *(u64 *)(r10 - 8) = r0
        \\  r2 = -16
        \\  r2 s>>= 2
        \\  r3 = *(u64 *)(r10 - 8)
        \\  r0 = r3
        \\  r0 += r2
        \\  exit
    ;
    const prog = comptime assembler.Assembler.comptimeAssembleAndVerify(src);
    const res = try Vm.executeVerified(&prog, &.{}, .{}, .{});
    // w0 += 0 zero-extends low 32 bits -> 0x12345678; (-16 >> 2) == -4; 0x12345678 - 4 == 0x12345674
    try std.testing.expectEqual(@as(u64, 0x1234_5674), res.exec.r0);

    // Custom helper callback
    const HelperCb = struct {
        fn call(id: i32, r1: u64, r2: u64, _: u64, _: u64, _: u64, _: ?*anyopaque) VmError!u64 {
            if (id != 42) return error.UnsupportedHelper;
            return r1 +% r2;
        }
    };
    const helper_src =
        \\  r1 = 19
        \\  r2 = 23
        \\  call 42
        \\  exit
    ;
    const hprog = comptime assembler.Assembler.comptimeAssembleAndVerify(helper_src);
    const hres = try Vm.executeVerified(&hprog, &.{}, .{}, .{ .helper_fn = HelperCb.call });
    try std.testing.expectEqual(@as(u64, 42), hres.exec.r0);
    try std.testing.expectEqual(@as(usize, 1), hres.exec.helper_calls);
}

test "VM executes at comptime too" {
    const prog = comptime assembler.Assembler.comptimeAssembleAndVerify(
        \\  r0 = 7
        \\  r0 *= 6
        \\  exit
    );
    const comptime_r0 = comptime blk: {
        const out = Vm.run(&prog, &.{}, .{}) catch unreachable;
        break :blk out.r0;
    };
    try std.testing.expectEqual(@as(u64, 42), comptime_r0);
}
