// Copyright (c) 2026 jk9576. All rights reserved.
// Corundum: Comptime-Verified eBPF Bytecode Assembler & CFG Verifier
// Licensed under the MIT License.

const std = @import("std");

pub const max_program_insns: usize = 4096;
pub const stack_size: usize = 512;
pub const stack_slots: usize = stack_size / 8;

pub const Reg = enum(u4) {
    r0 = 0, // Return value
    r1 = 1, // Arg 1 / Context pointer at entry
    r2 = 2, // Arg 2
    r3 = 3, // Arg 3
    r4 = 4, // Arg 4
    r5 = 5, // Arg 5
    r6 = 6, // Callee-saved 1
    r7 = 7, // Callee-saved 2
    r8 = 8, // Callee-saved 3
    r9 = 9, // Callee-saved 4
    r10 = 10, // Read-only stack frame pointer
    _,

    pub inline fn isReadOnly(self: Reg) bool {
        return self == .r10;
    }

    pub inline fn isValid(self: Reg) bool {
        return @backingInt(self) <= 10;
    }

    pub inline fn index(self: Reg) usize {
        return @backingInt(self);
    }
};

pub const Class = enum(u3) {
    ld = 0x00,
    ldx = 0x01,
    st = 0x02,
    stx = 0x03,
    alu32 = 0x04,
    jmp = 0x05,
    jmp32 = 0x06,
    alu64 = 0x07,
};

pub const AluOp = enum(u4) {
    add = 0x0,
    sub = 0x1,
    mul = 0x2,
    div = 0x3,
    or_op = 0x4,
    and_op = 0x5,
    lsh = 0x6,
    rsh = 0x7,
    neg = 0x8,
    mod = 0x9,
    xor_op = 0xa,
    mov = 0xb,
    arsh = 0xc,
    endian = 0xd,
};

pub const JmpOp = enum(u4) {
    ja = 0x0,
    jeq = 0x1,
    jgt = 0x2,
    jge = 0x3,
    jset = 0x4,
    jne = 0x5,
    jsgt = 0x6,
    jsge = 0x7,
    call = 0x8,
    exit = 0x9,
    jlt = 0xa,
    jle = 0xb,
    jslt = 0xc,
    jsle = 0xd,

    pub inline fn isConditional(self: JmpOp) bool {
        return switch (self) {
            .jeq, .jgt, .jge, .jset, .jne, .jsgt, .jsge, .jlt, .jle, .jslt, .jsle => true,
            .ja, .call, .exit => false,
        };
    }
};

pub const BswapMode = enum(u2) {
    to_le = 0, // BPF_ALU | BPF_END | BPF_TO_LE (0xd4)
    to_be = 1, // BPF_ALU | BPF_END | BPF_TO_BE (0xdc)
    swap = 2, // BPF_ALU64 | BPF_END (0xd7, RFC 9669 unconditional bswap)
};

pub const BswapWidth = enum(i32) {
    bits16 = 16,
    bits32 = 32,
    bits64 = 64,
};

/// RFC 9669 / Linux eBPF 64-bit instruction word (8 bytes, little-endian wire layout).
pub const RawInsn = packed struct {
    opcode: u8,
    dst: u4,
    src: u4,
    off: i16,
    imm: i32,

    /// Serialize to canonical 8-byte little-endian RFC 9669 representation.
    pub fn toBytes(self: RawInsn) [8]u8 {
        var out: [8]u8 = undefined;
        out[0] = self.opcode;
        out[1] = @as(u8, self.dst) | (@as(u8, self.src) << 4);
        std.mem.writeInt(i16, out[2..4], self.off, .little);
        std.mem.writeInt(i32, out[4..8], self.imm, .little);
        return out;
    }

    /// Deserialize from canonical 8-byte little-endian RFC 9669 representation.
    pub fn fromBytes(bytes: *const [8]u8) RawInsn {
        return .{
            .opcode = bytes[0],
            .dst = @truncate(bytes[1] & 0x0f),
            .src = @truncate(bytes[1] >> 4),
            .off = std.mem.readInt(i16, bytes[2..4], .little),
            .imm = std.mem.readInt(i32, bytes[4..8], .little),
        };
    }
};

/// Map Corundum logical memory size (0: 1B, 1: 2B, 2: 4B, 3: 8B) to RFC 9669 opcode bits [4:3].
/// RFC 9669: BPF_W=0x00 (4B), BPF_H=0x08 (2B), BPF_B=0x10 (1B), BPF_DW=0x18 (8B).
pub inline fn encodeMemSizeBits(size: u2) u8 {
    return switch (size) {
        0 => 0x10, // BPF_B (1B)
        1 => 0x08, // BPF_H (2B)
        2 => 0x00, // BPF_W (4B)
        3 => 0x18, // BPF_DW (8B)
    };
}

/// Map RFC 9669 opcode bits [4:3] back to Corundum logical memory size (0: 1B, 1: 2B, 2: 4B, 3: 8B).
pub inline fn decodeMemSizeBits(bits: u8) u2 {
    return switch (bits & 0x18) {
        0x10 => 0, // BPF_B (1B)
        0x08 => 1, // BPF_H (2B)
        0x00 => 2, // BPF_W (4B)
        0x18 => 3, // BPF_DW (8B)
        else => unreachable,
    };
}

pub inline fn memSizeBytes(size: u2) u8 {
    return @as(u8, 1) << size;
}

pub const BranchImm = struct { op: JmpOp, dst: Reg, imm: i32, off: i16 };
pub const BranchReg = struct { op: JmpOp, dst: Reg, src: Reg, off: i16 };

pub const Insn = union(enum) {
    alu_imm: struct { op: AluOp, is_64: bool, dst: Reg, imm: i32 },
    alu_reg: struct { op: AluOp, is_64: bool, dst: Reg, src: Reg },
    load: struct { dst: Reg, src: Reg, off: i16, size: u2 }, // 0: 1B, 1: 2B, 2: 4B, 3: 8B
    store_imm: struct { dst: Reg, off: i16, imm: i32, size: u2 },
    store_reg: struct { dst: Reg, src: Reg, off: i16, size: u2 },
    branch_imm: BranchImm,
    branch_reg: BranchReg,
    jump: struct { off: i16 },
    call: struct { func_id: i32 },
    exit: void,
    ld_imm64: struct { dst: Reg, imm: i64 },
    bswap: struct { dst: Reg, mode: BswapMode, width: BswapWidth },
    branch32_imm: BranchImm,
    branch32_reg: BranchReg,

    /// Number of 8-byte RFC 9669 bytecode slots occupied by this instruction (2 for ld_imm64, 1 otherwise).
    pub fn slotCount(self: Insn) usize {
        return switch (self) {
            .ld_imm64 => 2,
            else => 1,
        };
    }

    /// Encode the primary 8-byte RFC 9669 instruction word.
    /// For `.ld_imm64`, also call `encodeContinuation()` (or use `encodeProgram`/`encodeBytes`).
    pub fn encode(self: Insn) RawInsn {
        return switch (self) {
            .alu_imm => |a| RawInsn{
                .opcode = (@as(u8, @backingInt(a.op)) << 4) | 0x00 | (if (a.is_64) @as(u8, 0x07) else @as(u8, 0x04)),
                .dst = @backingInt(a.dst),
                .src = 0,
                .off = 0,
                .imm = if (a.op == .neg) 0 else a.imm,
            },
            .alu_reg => |a| RawInsn{
                .opcode = (@as(u8, @backingInt(a.op)) << 4) | 0x08 | (if (a.is_64) @as(u8, 0x07) else @as(u8, 0x04)),
                .dst = @backingInt(a.dst),
                .src = @backingInt(a.src),
                .off = 0,
                .imm = 0,
            },
            .load => |l| RawInsn{
                .opcode = 0x61 | encodeMemSizeBits(l.size), // BPF_LDX | BPF_MEM | size
                .dst = @backingInt(l.dst),
                .src = @backingInt(l.src),
                .off = l.off,
                .imm = 0,
            },
            .store_imm => |s| RawInsn{
                .opcode = 0x62 | encodeMemSizeBits(s.size), // BPF_ST | BPF_MEM | size
                .dst = @backingInt(s.dst),
                .src = 0,
                .off = s.off,
                .imm = s.imm,
            },
            .store_reg => |s| RawInsn{
                .opcode = 0x63 | encodeMemSizeBits(s.size), // BPF_STX | BPF_MEM | size
                .dst = @backingInt(s.dst),
                .src = @backingInt(s.src),
                .off = s.off,
                .imm = 0,
            },
            .branch_imm => |b| RawInsn{
                .opcode = (@as(u8, @backingInt(b.op)) << 4) | 0x00 | 0x05, // BPF_JMP | BPF_K
                .dst = @backingInt(b.dst),
                .src = 0,
                .off = b.off,
                .imm = b.imm,
            },
            .branch_reg => |b| RawInsn{
                .opcode = (@as(u8, @backingInt(b.op)) << 4) | 0x08 | 0x05, // BPF_JMP | BPF_X
                .dst = @backingInt(b.dst),
                .src = @backingInt(b.src),
                .off = b.off,
                .imm = 0,
            },
            .branch32_imm => |b| RawInsn{
                .opcode = (@as(u8, @backingInt(b.op)) << 4) | 0x00 | 0x06, // BPF_JMP32 | BPF_K
                .dst = @backingInt(b.dst),
                .src = 0,
                .off = b.off,
                .imm = b.imm,
            },
            .branch32_reg => |b| RawInsn{
                .opcode = (@as(u8, @backingInt(b.op)) << 4) | 0x08 | 0x06, // BPF_JMP32 | BPF_X
                .dst = @backingInt(b.dst),
                .src = @backingInt(b.src),
                .off = b.off,
                .imm = 0,
            },
            .jump => |j| RawInsn{
                .opcode = 0x05, // BPF_JMP | BPF_JA
                .dst = 0,
                .src = 0,
                .off = j.off,
                .imm = 0,
            },
            .call => |c| RawInsn{
                .opcode = 0x85, // BPF_JMP | BPF_CALL
                .dst = 0,
                .src = 0,
                .off = 0,
                .imm = c.func_id,
            },
            .exit => RawInsn{
                .opcode = 0x95, // BPF_JMP | BPF_EXIT
                .dst = 0,
                .src = 0,
                .off = 0,
                .imm = 0,
            },
            .ld_imm64 => |ld| blk: {
                const bits: u64 = @bitCast(ld.imm);
                const lo: u32 = @truncate(bits);
                break :blk RawInsn{
                    .opcode = 0x18, // BPF_LD | BPF_IMM | BPF_DW
                    .dst = @backingInt(ld.dst),
                    .src = 0,
                    .off = 0,
                    .imm = @bitCast(lo),
                };
            },
            .bswap => |bs| RawInsn{
                .opcode = switch (bs.mode) {
                    .to_le => 0xd4,
                    .to_be => 0xdc,
                    .swap => 0xd7,
                },
                .dst = @backingInt(bs.dst),
                .src = 0,
                .off = 0,
                .imm = @backingInt(bs.width),
            },
        };
    }

    /// Encode the trailing 8-byte continuation slot for 16-byte wide instructions (`.ld_imm64`).
    pub fn encodeContinuation(self: Insn) ?RawInsn {
        return switch (self) {
            .ld_imm64 => |ld| blk: {
                const bits: u64 = @bitCast(ld.imm);
                const hi: u32 = @truncate(bits >> 32);
                break :blk RawInsn{
                    .opcode = 0x00,
                    .dst = 0,
                    .src = 0,
                    .off = 0,
                    .imm = @bitCast(hi),
                };
            },
            else => null,
        };
    }

    pub fn jumpOffset(self: Insn) ?i16 {
        return switch (self) {
            .branch_imm => |b| b.off,
            .branch_reg => |b| b.off,
            .branch32_imm => |b| b.off,
            .branch32_reg => |b| b.off,
            .jump => |j| j.off,
            else => null,
        };
    }

    pub fn withJumpOffset(self: Insn, new_off: i16) Insn {
        var copy = self;
        switch (copy) {
            .branch_imm => |*b| b.off = new_off,
            .branch_reg => |*b| b.off = new_off,
            .branch32_imm => |*b| b.off = new_off,
            .branch32_reg => |*b| b.off = new_off,
            .jump => |*j| j.off = new_off,
            else => {},
        }
        return copy;
    }
};

pub const CodecError = error{
    BufferTooSmall,
    TruncatedInstruction,
    TruncatedWideInstruction,
    InvalidWideContinuation,
    InvalidOpcode,
    InvalidRegister,
    NonZeroReservedField,
    JumpIntoWideInstruction,
    OffsetOverflow,
    ProgramTooLarge,
};

/// Count total 8-byte RFC 9669 slots required to encode `insns`.
pub fn encodedSlotCount(insns: []const Insn) usize {
    var total: usize = 0;
    for (insns) |insn| {
        total += insn.slotCount();
    }
    return total;
}

/// Count total bytes required to encode `insns` into RFC 9669 raw bytecode.
pub fn encodedByteLen(insns: []const Insn) usize {
    return encodedSlotCount(insns) * 8;
}

/// Convert the offset of a jump at `pc` from 8-byte slots (bytecode, assembly text) to
/// instructions (`Insn`). Fails when the target is the second half of an `ld_imm64`.
pub fn logicalFromSlotOffset(insns: []const Insn, pc: usize, slot_off: i16) CodecError!i16 {
    var target: i64 = @as(i64, @intCast(pc)) + 1;
    var left: i64 = slot_off;
    while (left > 0) : (target += 1) {
        left -= if (target < insns.len) @intCast(insns[@intCast(target)].slotCount()) else 1;
        if (left < 0) return error.JumpIntoWideInstruction;
    }
    while (left < 0) {
        target -= 1;
        left += if (target >= 0) @intCast(insns[@intCast(target)].slotCount()) else 1;
        if (left > 0) return error.JumpIntoWideInstruction;
    }
    return @intCast(target - (@as(i64, @intCast(pc)) + 1));
}

/// Inverse of `logicalFromSlotOffset`; saturates at the ends of the i16 range.
pub fn slotFromLogicalOffset(insns: []const Insn, pc: usize, logical_off: i16) i16 {
    const next: i64 = @as(i64, @intCast(pc)) + 1;
    const end = next + logical_off;
    var slots: i64 = 0;
    var i = @min(next, end);
    while (i < @max(next, end)) : (i += 1) {
        slots += if (i >= 0 and i < insns.len) @intCast(insns[@intCast(i)].slotCount()) else 1;
    }
    return std.math.lossyCast(i16, if (logical_off < 0) -slots else slots);
}

/// Encode logical `[]const Insn` into RFC 9669 `[]RawInsn`, translating logical jump offsets
/// to 8-byte instruction-slot offsets whenever 2-slot `ld_imm64` instructions are present.
pub fn encodeProgram(insns: []const Insn, out_raw: []RawInsn) CodecError!usize {
    if (insns.len > max_program_insns) return error.ProgramTooLarge;

    var slot_of: [max_program_insns + 1]usize = undefined;
    var cur_slot: usize = 0;
    for (insns, 0..) |insn, i| {
        slot_of[i] = cur_slot;
        cur_slot += insn.slotCount();
    }
    slot_of[insns.len] = cur_slot;

    if (out_raw.len < cur_slot) return error.BufferTooSmall;

    var out_idx: usize = 0;
    for (insns, 0..) |insn, pc| {
        var raw = insn.encode();
        if (insn.jumpOffset()) |logical_off| {
            const target_signed: i64 = @as(i64, @intCast(pc)) + 1 + @as(i64, logical_off);
            const len: i64 = @intCast(insns.len);
            // Outside the program, every instruction counts as one slot.
            const raw_target: i64 = if (target_signed < 0)
                target_signed
            else if (target_signed > len)
                @as(i64, @intCast(cur_slot)) + (target_signed - len)
            else
                @intCast(slot_of[@intCast(target_signed)]);
            const raw_delta = raw_target - (@as(i64, @intCast(slot_of[pc])) + 1);
            raw.off = std.math.cast(i16, raw_delta) orelse return error.OffsetOverflow;
        }
        out_raw[out_idx] = raw;
        out_idx += 1;
        if (insn.encodeContinuation()) |cont| {
            out_raw[out_idx] = cont;
            out_idx += 1;
        }
    }
    return out_idx;
}

/// Encode logical `[]const Insn` directly into little-endian RFC 9669 raw bytecode bytes.
pub fn encodeBytes(insns: []const Insn, out_bytes: []u8) CodecError!usize {
    const slots = encodedSlotCount(insns);
    const needed = slots * 8;
    if (out_bytes.len < needed) return error.BufferTooSmall;
    if (slots > max_program_insns * 2) return error.ProgramTooLarge;

    var raw_buf: [max_program_insns * 2]RawInsn = undefined;
    const count = try encodeProgram(insns, raw_buf[0..slots]);
    for (raw_buf[0..count], 0..) |raw, i| {
        out_bytes[i * 8 ..][0..8].* = raw.toBytes();
    }
    return count * 8;
}

/// Encode a comptime-known instruction sequence directly into a comptime byte array.
pub fn comptimeEncodeBytes(comptime insns: []const Insn) [encodedByteLen(insns)]u8 {
    comptime {
        @setEvalBranchQuota(500_000);
        var out: [encodedByteLen(insns)]u8 = undefined;
        _ = encodeBytes(insns, &out) catch |err| {
            @compileError("Corundum comptime encode failed: " ++ @errorName(err));
        };
        return out;
    }
}

fn decodeReg(raw_reg: u4) CodecError!Reg {
    if (raw_reg > 10) return error.InvalidRegister;
    return @fromBackingInt(@intCast(raw_reg));
}

fn decodeBswapWidth(imm: i32) CodecError!BswapWidth {
    return switch (imm) {
        16 => .bits16,
        32 => .bits32,
        64 => .bits64,
        else => error.InvalidOpcode,
    };
}

/// Decode one RFC 9669 instruction starting at `raw_slots[0]` (consuming 1 slot, or 2 for `ld_imm64`).
/// Jump offsets remain in raw slot units; use `decodeProgram`/`decodeBytes` for full-program decoding.
pub fn decodeOne(raw_slots: []const RawInsn) CodecError!struct { insn: Insn, consumed: usize } {
    if (raw_slots.len == 0) return error.TruncatedInstruction;
    const r = raw_slots[0];
    const class_bits: u3 = @truncate(r.opcode & 0x07);
    const class: Class = @fromBackingInt(@intCast(class_bits));

    switch (class) {
        .ld => {
            if (r.opcode != 0x18) return error.InvalidOpcode;
            if (r.src != 0 or r.off != 0) return error.NonZeroReservedField;
            if (raw_slots.len < 2) return error.TruncatedWideInstruction;
            const c = raw_slots[1];
            if (c.opcode != 0x00 or c.dst != 0 or c.src != 0 or c.off != 0) {
                return error.InvalidWideContinuation;
            }
            const dst = try decodeReg(r.dst);
            const lo: u64 = @as(u32, @bitCast(r.imm));
            const hi: u64 = @as(u32, @bitCast(c.imm));
            const val: i64 = @bitCast(lo | (hi << 32));
            return .{ .insn = .{ .ld_imm64 = .{ .dst = dst, .imm = val } }, .consumed = 2 };
        },
        .ldx => {
            if ((r.opcode & 0xe0) != 0x60) return error.InvalidOpcode;
            if (r.imm != 0) return error.NonZeroReservedField;
            return .{
                .insn = .{ .load = .{
                    .dst = try decodeReg(r.dst),
                    .src = try decodeReg(r.src),
                    .off = r.off,
                    .size = decodeMemSizeBits(r.opcode),
                } },
                .consumed = 1,
            };
        },
        .st => {
            if ((r.opcode & 0xe0) != 0x60) return error.InvalidOpcode;
            if (r.src != 0) return error.NonZeroReservedField;
            return .{
                .insn = .{ .store_imm = .{
                    .dst = try decodeReg(r.dst),
                    .off = r.off,
                    .imm = r.imm,
                    .size = decodeMemSizeBits(r.opcode),
                } },
                .consumed = 1,
            };
        },
        .stx => {
            if ((r.opcode & 0xe0) != 0x60) return error.InvalidOpcode;
            if (r.imm != 0) return error.NonZeroReservedField;
            return .{
                .insn = .{ .store_reg = .{
                    .dst = try decodeReg(r.dst),
                    .src = try decodeReg(r.src),
                    .off = r.off,
                    .size = decodeMemSizeBits(r.opcode),
                } },
                .consumed = 1,
            };
        },
        .alu32, .alu64 => {
            const is_64 = (class == .alu64);
            const op_bits: u4 = @truncate(r.opcode >> 4);
            const src_is_reg = (r.opcode & 0x08) != 0;
            if (op_bits > 0x0d) return error.InvalidOpcode;
            const op: AluOp = @fromBackingInt(@intCast(op_bits));

            if (op == .endian) {
                if (r.src != 0 or r.off != 0) return error.NonZeroReservedField;
                const width = try decodeBswapWidth(r.imm);
                const mode: BswapMode = if (is_64) blk: {
                    if (src_is_reg) return error.InvalidOpcode;
                    break :blk .swap;
                } else (if (src_is_reg) BswapMode.to_be else BswapMode.to_le);
                return .{
                    .insn = .{ .bswap = .{
                        .dst = try decodeReg(r.dst),
                        .mode = mode,
                        .width = width,
                    } },
                    .consumed = 1,
                };
            }

            if (op == .neg) {
                if (src_is_reg) return error.InvalidOpcode;
                if (r.src != 0 or r.off != 0 or r.imm != 0) return error.NonZeroReservedField;
                return .{
                    .insn = .{ .alu_imm = .{
                        .op = .neg,
                        .is_64 = is_64,
                        .dst = try decodeReg(r.dst),
                        .imm = 0,
                    } },
                    .consumed = 1,
                };
            }

            if (r.off != 0) return error.NonZeroReservedField;
            if (src_is_reg) {
                if (r.imm != 0) return error.NonZeroReservedField;
                return .{
                    .insn = .{ .alu_reg = .{
                        .op = op,
                        .is_64 = is_64,
                        .dst = try decodeReg(r.dst),
                        .src = try decodeReg(r.src),
                    } },
                    .consumed = 1,
                };
            } else {
                if (r.src != 0) return error.NonZeroReservedField;
                return .{
                    .insn = .{ .alu_imm = .{
                        .op = op,
                        .is_64 = is_64,
                        .dst = try decodeReg(r.dst),
                        .imm = r.imm,
                    } },
                    .consumed = 1,
                };
            }
        },
        .jmp, .jmp32 => {
            const is_32 = (class == .jmp32);
            const op_bits: u4 = @truncate(r.opcode >> 4);
            const src_is_reg = (r.opcode & 0x08) != 0;
            if (op_bits > 0x0d) return error.InvalidOpcode;
            const op: JmpOp = @fromBackingInt(@intCast(op_bits));

            if (op == .ja) {
                if (is_32 or src_is_reg) return error.InvalidOpcode;
                if (r.dst != 0 or r.src != 0 or r.imm != 0) return error.NonZeroReservedField;
                return .{ .insn = .{ .jump = .{ .off = r.off } }, .consumed = 1 };
            }
            if (op == .call) {
                if (is_32 or src_is_reg) return error.InvalidOpcode;
                if (r.dst != 0 or r.src != 0 or r.off != 0) return error.NonZeroReservedField;
                return .{ .insn = .{ .call = .{ .func_id = r.imm } }, .consumed = 1 };
            }
            if (op == .exit) {
                if (is_32 or src_is_reg) return error.InvalidOpcode;
                if (r.dst != 0 or r.src != 0 or r.off != 0 or r.imm != 0) return error.NonZeroReservedField;
                return .{ .insn = .exit, .consumed = 1 };
            }

            if (src_is_reg) {
                if (r.imm != 0) return error.NonZeroReservedField;
                const dst = try decodeReg(r.dst);
                const src = try decodeReg(r.src);
                if (is_32) {
                    return .{
                        .insn = .{ .branch32_reg = .{ .op = op, .dst = dst, .src = src, .off = r.off } },
                        .consumed = 1,
                    };
                }
                return .{
                    .insn = .{ .branch_reg = .{ .op = op, .dst = dst, .src = src, .off = r.off } },
                    .consumed = 1,
                };
            } else {
                if (r.src != 0) return error.NonZeroReservedField;
                const dst = try decodeReg(r.dst);
                if (is_32) {
                    return .{
                        .insn = .{ .branch32_imm = .{ .op = op, .dst = dst, .imm = r.imm, .off = r.off } },
                        .consumed = 1,
                    };
                }
                return .{
                    .insn = .{ .branch_imm = .{ .op = op, .dst = dst, .imm = r.imm, .off = r.off } },
                    .consumed = 1,
                };
            }
        },
    }
}

/// Decode a full RFC 9669 `[]const RawInsn` program into logical `[]Insn`, translating
/// raw 8-byte slot jump offsets into logical `Insn` indices and rejecting jumps into wide slots.
pub fn decodeProgram(raw_slots: []const RawInsn, out_insns: []Insn) CodecError!usize {
    if (raw_slots.len > max_program_insns * 2) return error.ProgramTooLarge;

    const no_insn: u16 = std.math.maxInt(u16);
    var slot_to_insn: [max_program_insns * 2]u16 = undefined;
    var insn_to_slot: [max_program_insns]u16 = undefined;

    var slot_pc: usize = 0;
    var insn_count: usize = 0;
    while (slot_pc < raw_slots.len) {
        if (insn_count >= max_program_insns) return error.ProgramTooLarge;
        if (insn_count >= out_insns.len) return error.BufferTooSmall;
        const dec = try decodeOne(raw_slots[slot_pc..]);
        out_insns[insn_count] = dec.insn;
        insn_to_slot[insn_count] = @intCast(slot_pc);
        slot_to_insn[slot_pc] = @intCast(insn_count);
        if (dec.consumed == 2) {
            slot_to_insn[slot_pc + 1] = no_insn;
        }
        slot_pc += dec.consumed;
        insn_count += 1;
    }

    // Translate raw slot offsets into logical instruction offsets
    for (out_insns[0..insn_count], 0..) |*insn, pc| {
        if (insn.jumpOffset()) |raw_off| {
            const raw_target: i64 = @as(i64, insn_to_slot[pc]) + 1 + raw_off;
            const slots: i64 = @intCast(raw_slots.len);
            // A target outside the program stays as far outside, for the verifier to report.
            const target: i64 = if (raw_target < 0)
                raw_target
            else if (raw_target >= slots)
                @as(i64, @intCast(insn_count)) + (raw_target - slots)
            else blk: {
                const target_insn = slot_to_insn[@intCast(raw_target)];
                if (target_insn == no_insn) return error.JumpIntoWideInstruction;
                break :blk target_insn;
            };
            const logical_delta = target - (@as(i64, @intCast(pc)) + 1);
            insn.* = insn.withJumpOffset(std.math.cast(i16, logical_delta) orelse return error.OffsetOverflow);
        }
    }

    return insn_count;
}

/// Decode raw little-endian RFC 9669 bytecode bytes into logical `[]Insn`.
pub fn decodeBytes(bytes: []const u8, out_insns: []Insn) CodecError!usize {
    if (bytes.len % 8 != 0) return error.TruncatedInstruction;
    const slot_count = bytes.len / 8;
    if (slot_count > max_program_insns * 2) return error.ProgramTooLarge;

    var raw_buf: [max_program_insns * 2]RawInsn = undefined;
    for (0..slot_count) |i| {
        raw_buf[i] = RawInsn.fromBytes(bytes[i * 8 ..][0..8]);
    }
    return decodeProgram(raw_buf[0..slot_count], out_insns);
}

pub const VerifierError = error{
    ProgramEmpty,
    ProgramTooLarge,
    MissingExitInstruction,
    CyclicJumpDetected,
    JumpOutOfBounds,
    UnalignedMemoryAccess,
    ReadOnlyRegisterModified,
    UninitializedRegisterRead,
    DivisionByZero,
    InvalidRegister,
    InvalidOpcode,
    StackOutOfBounds,
    InvalidPointerDereference,
    UninitializedStackRead,
    InvalidShiftAmount,
    InvalidHelperCall,
    InvalidPointerArithmetic,
    ControlFlowTooComplex,
};

pub const RegKind = enum(u2) {
    uninit = 0,
    scalar = 1,
    ptr_to_ctx = 2,
    ptr_to_stack = 3,
};

pub const RegState = struct {
    kind: RegKind = .uninit,
    has_const: bool = false,
    non_zero: bool = false,
    has_ptr_off: bool = false,
    ptr_off: i32 = 0,
    const_val: i64 = 0,

    pub const uninit: RegState = .{};

    pub fn unknownScalar() RegState {
        return .{ .kind = .scalar };
    }

    pub fn knownScalar(val: i64) RegState {
        return .{
            .kind = .scalar,
            .has_const = true,
            .non_zero = val != 0,
            .const_val = val,
        };
    }

    pub fn ctxPtr(off: i32) RegState {
        return .{
            .kind = .ptr_to_ctx,
            .has_ptr_off = true,
            .ptr_off = off,
            .non_zero = true,
        };
    }

    pub fn stackPtr(off: i32) RegState {
        return .{
            .kind = .ptr_to_stack,
            .has_ptr_off = true,
            .ptr_off = off,
            .non_zero = true,
        };
    }

    /// Whether the value, or only its low 32 bits, is known to differ from zero.
    /// `non_zero` speaks about all 64 bits: 0x100000000 has a zero low half.
    fn provenNonZero(self: RegState, is_64: bool) bool {
        if (is_64) return self.non_zero;
        return self.has_const and @as(u32, @truncate(@as(u64, @bitCast(self.const_val)))) != 0;
    }

    pub fn join(a: RegState, b: RegState) RegState {
        if (a.kind == .uninit or b.kind == .uninit) return .uninit;
        if (a.kind != b.kind) return .uninit;

        return switch (a.kind) {
            .uninit => .uninit,
            .scalar => blk: {
                const same_const = a.has_const and b.has_const and a.const_val == b.const_val;
                break :blk .{
                    .kind = .scalar,
                    .has_const = same_const,
                    .const_val = if (same_const) a.const_val else 0,
                    .non_zero = a.non_zero and b.non_zero,
                };
            },
            .ptr_to_ctx, .ptr_to_stack => blk: {
                const same_off = a.has_ptr_off and b.has_ptr_off and a.ptr_off == b.ptr_off;
                break :blk .{
                    .kind = a.kind,
                    .has_ptr_off = same_off,
                    .ptr_off = if (same_off) a.ptr_off else 0,
                    .non_zero = true,
                };
            },
        };
    }
};

const SpillSlot = packed struct {
    kind: RegKind = .uninit,
    has_ptr_off: bool = false,
    non_zero: bool = false,
    _pad: u4 = 0,
    ptr_off: i16 = 0,
};

pub const VerifierState = struct {
    regs: [11]RegState,
    stack_init: [8]u64, // 512 bits: bit (512 + off) == 1 iff stack byte initialized on all paths
    spill_mask: u64, // 64 bits: bit slot == 1 iff aligned 8-byte slot holds a spilled pointer/typed reg
    spills: [stack_slots]SpillSlot,

    pub fn entry() VerifierState {
        var st = VerifierState{
            .regs = @splat(.uninit),
            .stack_init = @splat(0),
            .spill_mask = 0,
            .spills = @splat(.{}),
        };
        st.regs[1] = RegState.ctxPtr(0);
        st.regs[10] = RegState.stackPtr(0);
        return st;
    }

    pub fn join(a: VerifierState, b: VerifierState) VerifierState {
        var out = VerifierState{
            .regs = undefined,
            .stack_init = undefined,
            .spill_mask = a.spill_mask & b.spill_mask,
            .spills = @splat(.{}),
        };
        for (0..11) |i| {
            out.regs[i] = RegState.join(a.regs[i], b.regs[i]);
        }
        for (0..8) |w| {
            out.stack_init[w] = a.stack_init[w] & b.stack_init[w];
        }
        var mask = out.spill_mask;
        while (mask != 0) {
            const slot: usize = @ctz(mask);
            mask &= mask - 1;
            const sa = a.spills[slot];
            const sb = b.spills[slot];
            if (sa.kind == sb.kind and sa.kind != .uninit) {
                const same_off = sa.has_ptr_off and sb.has_ptr_off and sa.ptr_off == sb.ptr_off;
                out.spills[slot] = .{
                    .kind = sa.kind,
                    .has_ptr_off = same_off,
                    .ptr_off = if (same_off) sa.ptr_off else 0,
                    .non_zero = sa.non_zero and sb.non_zero,
                };
            } else {
                out.spill_mask &= ~(@as(u64, 1) << @intCast(slot));
            }
        }
        return out;
    }

    fn isStackRangeInitialized(self: *const VerifierState, start_byte: usize, len: usize) bool {
        var i: usize = 0;
        while (i < len) : (i += 1) {
            const b = start_byte + i;
            const word = b >> 6;
            const bit: u6 = @truncate(b & 63);
            if ((self.stack_init[word] & (@as(u64, 1) << bit)) == 0) return false;
        }
        return true;
    }

    fn markStackRangeInitialized(self: *VerifierState, start_byte: usize, len: usize) void {
        var i: usize = 0;
        while (i < len) : (i += 1) {
            const b = start_byte + i;
            const word = b >> 6;
            const bit: u6 = @truncate(b & 63);
            self.stack_init[word] |= (@as(u64, 1) << bit);
        }
    }

    fn clearSpillForRange(self: *VerifierState, start_byte: usize, len: usize) void {
        const first_slot = start_byte / 8;
        const last_slot = (start_byte + len - 1) / 8;
        var s = first_slot;
        while (s <= last_slot) : (s += 1) {
            self.spill_mask &= ~(@as(u64, 1) << @intCast(s));
            self.spills[s] = .{};
        }
    }

    fn storeSpill(self: *VerifierState, slot: usize, reg_st: RegState) void {
        if (reg_st.kind == .ptr_to_ctx or reg_st.kind == .ptr_to_stack) {
            const fits_i16 = reg_st.has_ptr_off and
                reg_st.ptr_off >= std.math.minInt(i16) and
                reg_st.ptr_off <= std.math.maxInt(i16);
            self.spill_mask |= (@as(u64, 1) << @intCast(slot));
            self.spills[slot] = .{
                .kind = reg_st.kind,
                .has_ptr_off = fits_i16,
                .non_zero = true,
                .ptr_off = if (fits_i16) @intCast(reg_st.ptr_off) else 0,
            };
        } else if (reg_st.kind == .scalar and reg_st.non_zero) {
            self.spill_mask |= (@as(u64, 1) << @intCast(slot));
            self.spills[slot] = .{
                .kind = .scalar,
                .has_ptr_off = false,
                .non_zero = true,
                .ptr_off = 0,
            };
        } else {
            self.spill_mask &= ~(@as(u64, 1) << @intCast(slot));
            self.spills[slot] = .{};
        }
    }

    fn loadSpill(self: *const VerifierState, slot: usize) ?RegState {
        if ((self.spill_mask & (@as(u64, 1) << @intCast(slot))) == 0) return null;
        const sp = self.spills[slot];
        return .{
            .kind = sp.kind,
            .has_ptr_off = sp.has_ptr_off,
            .non_zero = sp.non_zero,
            .ptr_off = sp.ptr_off,
        };
    }
};

pub const VerifyOptions = struct {
    /// Optional context buffer size bound in bytes. When set, ctx loads must satisfy `off + size <= ctx_size`.
    ctx_size: ?usize = null,
    /// Allow writes through `ptr_to_ctx` (disabled by default for read-only filter contexts).
    allow_ctx_write: bool = false,
    /// When true, register `div`/`mod` requires the verifier to statically prove divisor != 0.
    require_proven_nonzero_div: bool = false,
};

pub const VerifyReport = struct {
    insn_count: usize = 0,
    encoded_slots: usize = 0,
    reachable_insns: usize = 0,
    unreachable_insns: usize = 0,
    exit_count: usize = 0,
    branch_count: usize = 0,
    helper_calls: usize = 0,
    max_stack_depth: u16 = 0,
    uses_ctx: bool = false,
    proved_nonzero_divs: usize = 0,
    exit_r0_const: ?i64 = null,
};

pub const Diagnostic = struct {
    pc: usize,
    err: VerifierError,
};

pub const DiagnoseResult = union(enum) {
    ok: VerifyReport,
    err: Diagnostic,
};

const max_pending_targets: usize = 256;

const PendingTarget = struct {
    pc: usize,
    state: VerifierState,
};

const PendingTable = struct {
    entries: [max_pending_targets]PendingTarget = undefined,
    len: usize = 0,

    fn mergeInto(self: *PendingTable, target_pc: usize, st: VerifierState) VerifierError!void {
        for (self.entries[0..self.len]) |*entry| {
            if (entry.pc == target_pc) {
                entry.state = VerifierState.join(entry.state, st);
                return;
            }
        }
        if (self.len >= max_pending_targets) return error.ControlFlowTooComplex;
        self.entries[self.len] = .{ .pc = target_pc, .state = st };
        self.len += 1;
    }

    fn take(self: *PendingTable, pc: usize) ?VerifierState {
        for (self.entries[0..self.len], 0..) |entry, i| {
            if (entry.pc == pc) {
                const st = entry.state;
                self.len -= 1;
                if (i < self.len) {
                    self.entries[i] = self.entries[self.len];
                }
                return st;
            }
        }
        return null;
    }
};

pub fn applyBswap(val: u64, mode: BswapMode, width: BswapWidth) u64 {
    return switch (width) {
        .bits16 => blk: {
            const v: u16 = @truncate(val);
            const res: u16 = switch (mode) {
                .to_le => std.mem.nativeToLittle(u16, v),
                .to_be => std.mem.nativeToBig(u16, v),
                .swap => @byteSwap(v),
            };
            break :blk @as(u64, res);
        },
        .bits32 => blk: {
            const v: u32 = @truncate(val);
            const res: u32 = switch (mode) {
                .to_le => std.mem.nativeToLittle(u32, v),
                .to_be => std.mem.nativeToBig(u32, v),
                .swap => @byteSwap(v),
            };
            break :blk @as(u64, res);
        },
        .bits64 => switch (mode) {
            .to_le => std.mem.nativeToLittle(u64, val),
            .to_be => std.mem.nativeToBig(u64, val),
            .swap => @byteSwap(val),
        },
    };
}

fn evalScalarAlu(op: AluOp, is_64: bool, lhs_i: i64, rhs_i: i64) ?i64 {
    const lhs: u64 = @bitCast(lhs_i);
    const rhs: u64 = @bitCast(rhs_i);
    if (is_64) {
        const res: u64 = switch (op) {
            .add => lhs +% rhs,
            .sub => lhs -% rhs,
            .mul => lhs *% rhs,
            .div => if (rhs == 0) return null else lhs / rhs,
            .mod => if (rhs == 0) return null else lhs % rhs,
            .or_op => lhs | rhs,
            .and_op => lhs & rhs,
            .xor_op => lhs ^ rhs,
            .lsh => lhs << @as(u6, @truncate(rhs)),
            .rsh => lhs >> @as(u6, @truncate(rhs)),
            .arsh => @bitCast(@as(i64, @bitCast(lhs)) >> @as(u6, @truncate(rhs))),
            .neg => @bitCast(-%@as(i64, @bitCast(lhs))),
            .mov => rhs,
            .endian => return null,
        };
        return @bitCast(res);
    } else {
        const l32: u32 = @truncate(lhs);
        const r32: u32 = @truncate(rhs);
        const res32: u32 = switch (op) {
            .add => l32 +% r32,
            .sub => l32 -% r32,
            .mul => l32 *% r32,
            .div => if (r32 == 0) return null else l32 / r32,
            .mod => if (r32 == 0) return null else l32 % r32,
            .or_op => l32 | r32,
            .and_op => l32 & r32,
            .xor_op => l32 ^ r32,
            .lsh => l32 << @as(u5, @truncate(r32)),
            .rsh => l32 >> @as(u5, @truncate(r32)),
            .arsh => @bitCast(@as(i32, @bitCast(l32)) >> @as(u5, @truncate(r32))),
            .neg => @bitCast(-%@as(i32, @bitCast(l32))),
            .mov => r32,
            .endian => return null,
        };
        return @bitCast(@as(u64, res32));
    }
}

pub fn evalBranchCond(op: JmpOp, is_32: bool, lhs_u64: u64, rhs_u64: u64) bool {
    if (is_32) {
        const lu: u32 = @truncate(lhs_u64);
        const ru: u32 = @truncate(rhs_u64);
        const ls: i32 = @bitCast(lu);
        const rs: i32 = @bitCast(ru);
        return switch (op) {
            .jeq => lu == ru,
            .jne => lu != ru,
            .jgt => lu > ru,
            .jge => lu >= ru,
            .jlt => lu < ru,
            .jle => lu <= ru,
            .jsgt => ls > rs,
            .jsge => ls >= rs,
            .jslt => ls < rs,
            .jsle => ls <= rs,
            .jset => (lu & ru) != 0,
            .ja, .call, .exit => false,
        };
    } else {
        const ls: i64 = @bitCast(lhs_u64);
        const rs: i64 = @bitCast(rhs_u64);
        return switch (op) {
            .jeq => lhs_u64 == rhs_u64,
            .jne => lhs_u64 != rhs_u64,
            .jgt => lhs_u64 > rhs_u64,
            .jge => lhs_u64 >= rhs_u64,
            .jlt => lhs_u64 < rhs_u64,
            .jle => lhs_u64 <= rhs_u64,
            .jsgt => ls > rs,
            .jsge => ls >= rs,
            .jslt => ls < rs,
            .jsle => ls <= rs,
            .jset => (lhs_u64 & rhs_u64) != 0,
            .ja, .call, .exit => false,
        };
    }
}

fn refineBranchImm(
    op: JmpOp,
    is_32: bool,
    dst: RegState,
    imm: i32,
    taken: *RegState,
    fallthrough: *RegState,
) void {
    if (dst.kind != .scalar) return;
    if (is_32) {
        const imm_u32: u32 = @bitCast(imm);
        switch (op) {
            .jeq => {
                if (imm_u32 != 0) taken.non_zero = true;
                if (imm_u32 == 0) fallthrough.non_zero = true;
            },
            .jne => {
                if (imm_u32 == 0) taken.non_zero = true;
                if (imm_u32 != 0) fallthrough.non_zero = true;
            },
            .jgt => taken.non_zero = true, // unsigned x > imm >= 0 => x != 0
            .jge => if (imm_u32 > 0) {
                taken.non_zero = true;
            },
            .jsgt => if (imm >= 0) {
                taken.non_zero = true;
            },
            .jsge => if (imm > 0) {
                taken.non_zero = true;
            },
            .jslt => if (imm <= 0) {
                taken.non_zero = true;
            },
            .jset => if (imm_u32 != 0) {
                taken.non_zero = true;
            },
            else => {},
        }
        return;
    }

    const imm64: i64 = imm;
    const imm_u64: u64 = @bitCast(imm64);
    switch (op) {
        .jeq => {
            taken.* = RegState.knownScalar(imm64);
            if (imm64 == 0) fallthrough.non_zero = true;
        },
        .jne => {
            fallthrough.* = RegState.knownScalar(imm64);
            if (imm64 == 0) taken.non_zero = true;
        },
        .jgt => {
            taken.non_zero = true; // unsigned dst > imm_u64 => dst >= 1
        },
        .jge => {
            if (imm_u64 > 0) taken.non_zero = true;
        },
        .jlt => {
            if (imm_u64 == 1) {
                taken.* = RegState.knownScalar(0);
                fallthrough.non_zero = true;
            }
        },
        .jle => {
            if (imm_u64 == 0) {
                taken.* = RegState.knownScalar(0);
                fallthrough.non_zero = true;
            }
        },
        .jsgt => {
            if (imm64 >= 0) taken.non_zero = true;
        },
        .jsge => {
            if (imm64 > 0) taken.non_zero = true;
        },
        .jslt => {
            if (imm64 <= 0) taken.non_zero = true;
        },
        .jsle => {
            if (imm64 < 0) taken.non_zero = true;
        },
        .jset => {
            if (imm_u64 != 0) taken.non_zero = true;
        },
        else => {},
    }
}

fn refineBranchReg(
    op: JmpOp,
    is_32: bool,
    dst: RegState,
    src: RegState,
    taken_dst: *RegState,
    taken_src: *RegState,
    fall_dst: *RegState,
    fall_src: *RegState,
) void {
    if (src.kind == .scalar and src.has_const and dst.kind == .scalar) {
        if (!is_32 and src.const_val >= std.math.minInt(i32) and src.const_val <= std.math.maxInt(i32)) {
            refineBranchImm(op, false, dst, @intCast(src.const_val), taken_dst, fall_dst);
        } else if (is_32) {
            const s32: i32 = @bitCast(@as(u32, @truncate(@as(u64, @bitCast(src.const_val)))));
            refineBranchImm(op, true, dst, s32, taken_dst, fall_dst);
        }
    }
    if (dst.kind == .scalar and src.kind == .scalar) {
        if (op == .jeq) {
            if (src.provenNonZero(!is_32)) taken_dst.non_zero = true;
            if (dst.provenNonZero(!is_32)) taken_src.non_zero = true;
        } else if (op == .jne) {
            if (src.provenNonZero(!is_32)) fall_dst.non_zero = true;
            if (dst.provenNonZero(!is_32)) fall_src.non_zero = true;
        }
    }
}

pub const Verifier = struct {
    /// Structural validation pass over all instructions (registers, opcode legality, DAG edges).
    fn checkStructure(insns: []const Insn) ?Diagnostic {
        if (insns.len == 0) return .{ .pc = 0, .err = error.ProgramEmpty };
        if (insns.len > max_program_insns) return .{ .pc = 0, .err = error.ProgramTooLarge };

        for (insns, 0..) |insn, pc| {
            switch (insn) {
                .exit => {},
                .call => |c| {
                    if (c.func_id <= 0) return .{ .pc = pc, .err = error.InvalidHelperCall };
                },
                .jump => |j| {
                    if (j.off <= 0) return .{ .pc = pc, .err = error.CyclicJumpDetected };
                    const target = pc + 1 + @as(usize, @intCast(j.off));
                    if (target >= insns.len) return .{ .pc = pc, .err = error.JumpOutOfBounds };
                },
                .branch_imm => |b| {
                    if (!b.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (!b.op.isConditional()) return .{ .pc = pc, .err = error.InvalidOpcode };
                    if (b.off <= 0) return .{ .pc = pc, .err = error.CyclicJumpDetected };
                    const target = pc + 1 + @as(usize, @intCast(b.off));
                    if (target >= insns.len) return .{ .pc = pc, .err = error.JumpOutOfBounds };
                },
                .branch_reg => |b| {
                    if (!b.dst.isValid() or !b.src.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (!b.op.isConditional()) return .{ .pc = pc, .err = error.InvalidOpcode };
                    if (b.off <= 0) return .{ .pc = pc, .err = error.CyclicJumpDetected };
                    const target = pc + 1 + @as(usize, @intCast(b.off));
                    if (target >= insns.len) return .{ .pc = pc, .err = error.JumpOutOfBounds };
                },
                .branch32_imm => |b| {
                    if (!b.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (!b.op.isConditional()) return .{ .pc = pc, .err = error.InvalidOpcode };
                    if (b.off <= 0) return .{ .pc = pc, .err = error.CyclicJumpDetected };
                    const target = pc + 1 + @as(usize, @intCast(b.off));
                    if (target >= insns.len) return .{ .pc = pc, .err = error.JumpOutOfBounds };
                },
                .branch32_reg => |b| {
                    if (!b.dst.isValid() or !b.src.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (!b.op.isConditional()) return .{ .pc = pc, .err = error.InvalidOpcode };
                    if (b.off <= 0) return .{ .pc = pc, .err = error.CyclicJumpDetected };
                    const target = pc + 1 + @as(usize, @intCast(b.off));
                    if (target >= insns.len) return .{ .pc = pc, .err = error.JumpOutOfBounds };
                },
                .alu_imm => |a| {
                    if (!a.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (a.op == .endian) {
                        if (a.imm != 16 and a.imm != 32 and a.imm != 64) {
                            return .{ .pc = pc, .err = error.InvalidOpcode };
                        }
                    }
                    if (a.op == .neg and a.imm != 0) {
                        return .{ .pc = pc, .err = error.InvalidOpcode };
                    }
                },
                .alu_reg => |a| {
                    if (!a.dst.isValid() or !a.src.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                    if (a.op == .neg or a.op == .endian) return .{ .pc = pc, .err = error.InvalidOpcode };
                },
                .load => |l| {
                    if (!l.dst.isValid() or !l.src.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                },
                .store_imm => |s| {
                    if (!s.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                },
                .store_reg => |s| {
                    if (!s.dst.isValid() or !s.src.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                },
                .ld_imm64 => |ld| {
                    if (!ld.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                },
                .bswap => |bs| {
                    if (!bs.dst.isValid()) return .{ .pc = pc, .err = error.InvalidRegister };
                },
            }
        }
        return null;
    }

    fn verifyMemoryAccess(
        st: *VerifierState,
        base_reg: Reg,
        off: i16,
        size: u2,
        is_write: bool,
        src_val: ?RegState,
        options: VerifyOptions,
        report: *VerifyReport,
    ) VerifierError!?RegState {
        const base = st.regs[base_reg.index()];
        if (base.kind == .uninit) return error.UninitializedRegisterRead;
        if (base.kind != .ptr_to_stack and base.kind != .ptr_to_ctx) {
            return error.InvalidPointerDereference;
        }
        if (!base.has_ptr_off) {
            return if (base.kind == .ptr_to_stack) error.StackOutOfBounds else error.InvalidPointerDereference;
        }

        const size_bytes: i64 = memSizeBytes(size);
        const eff_off: i64 = @as(i64, base.ptr_off) + @as(i64, off);

        // Alignment invariant checked prior to bounds/init checks
        if (@rem(eff_off, size_bytes) != 0) return error.UnalignedMemoryAccess;

        if (base.kind == .ptr_to_stack) {
            if (eff_off < -@as(i64, stack_size) or eff_off + size_bytes > 0) {
                return error.StackOutOfBounds;
            }
            const depth: u16 = @intCast(-eff_off);
            if (depth > report.max_stack_depth) report.max_stack_depth = depth;

            const start_byte: usize = @intCast(@as(i64, stack_size) + eff_off);
            const len: usize = @intCast(size_bytes);

            if (is_write) {
                st.markStackRangeInitialized(start_byte, len);
                if (len == 8 and (start_byte % 8) == 0) {
                    const slot = start_byte / 8;
                    if (src_val) |sv| {
                        st.storeSpill(slot, sv);
                    } else {
                        st.clearSpillForRange(start_byte, len);
                    }
                } else {
                    st.clearSpillForRange(start_byte, len);
                }
                return null;
            } else {
                if (!st.isStackRangeInitialized(start_byte, len)) {
                    return error.UninitializedStackRead;
                }
                if (len == 8 and (start_byte % 8) == 0) {
                    if (st.loadSpill(start_byte / 8)) |spilled| {
                        return spilled;
                    }
                }
                return RegState.unknownScalar();
            }
        } else {
            // ptr_to_ctx
            report.uses_ctx = true;
            if (is_write and !options.allow_ctx_write) {
                return error.InvalidPointerDereference;
            }
            if (eff_off < 0) return error.InvalidPointerDereference;
            if (options.ctx_size) |limit| {
                if (@as(u64, @intCast(eff_off + size_bytes)) > limit) {
                    return error.InvalidPointerDereference;
                }
            }
            return if (is_write) null else RegState.unknownScalar();
        }
    }

    /// Run full structural + topological CFG abstract-interpretation verification,
    /// returning either a detailed `VerifyReport` or a pinpointed `Diagnostic`.
    pub fn diagnose(insns: []const Insn, options: VerifyOptions) DiagnoseResult {
        if (checkStructure(insns)) |diag| {
            return .{ .err = diag };
        }

        var report = VerifyReport{
            .insn_count = insns.len,
            .encoded_slots = encodedSlotCount(insns),
        };

        var pending = PendingTable{};
        var fallthrough: ?VerifierState = VerifierState.entry();
        var exit_r0_agreed: bool = false;
        var exit_r0_val: ?i64 = null;

        for (insns, 0..) |insn, pc| {
            const incoming_pending = pending.take(pc);
            var st: VerifierState = blk: {
                if (fallthrough) |ft| {
                    if (incoming_pending) |p| {
                        break :blk VerifierState.join(ft, p);
                    }
                    break :blk ft;
                } else if (incoming_pending) |p| {
                    break :blk p;
                } else {
                    report.unreachable_insns += 1;
                    continue;
                }
            };

            report.reachable_insns += 1;

            switch (insn) {
                .exit => {
                    if (st.regs[0].kind == .uninit) {
                        return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                    }
                    report.exit_count += 1;
                    if (!exit_r0_agreed) {
                        exit_r0_agreed = true;
                        exit_r0_val = if (st.regs[0].kind == .scalar and st.regs[0].has_const) st.regs[0].const_val else null;
                    } else if (exit_r0_val) |prev| {
                        if (!(st.regs[0].kind == .scalar and st.regs[0].has_const and st.regs[0].const_val == prev)) {
                            exit_r0_val = null;
                        }
                    }
                    fallthrough = null;
                },

                .ld_imm64 => |ld| {
                    if (ld.dst.isReadOnly()) return .{ .err = .{ .pc = pc, .err = error.ReadOnlyRegisterModified } };
                    st.regs[ld.dst.index()] = RegState.knownScalar(ld.imm);
                    fallthrough = st;
                },

                .bswap => |bs| {
                    if (bs.dst.isReadOnly()) return .{ .err = .{ .pc = pc, .err = error.ReadOnlyRegisterModified } };
                    const cur = st.regs[bs.dst.index()];
                    if (cur.kind == .uninit) return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                    if (cur.kind != .scalar) return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                    if (cur.has_const) {
                        const swapped = applyBswap(@bitCast(cur.const_val), bs.mode, bs.width);
                        st.regs[bs.dst.index()] = RegState.knownScalar(@bitCast(swapped));
                    } else {
                        st.regs[bs.dst.index()] = RegState.unknownScalar();
                    }
                    fallthrough = st;
                },

                .alu_imm => |a| {
                    if (a.dst.isReadOnly()) return .{ .err = .{ .pc = pc, .err = error.ReadOnlyRegisterModified } };
                    if (a.op == .div or a.op == .mod) {
                        if (a.imm == 0) return .{ .err = .{ .pc = pc, .err = error.DivisionByZero } };
                    }
                    if (a.op == .lsh or a.op == .rsh or a.op == .arsh) {
                        const max_shift: i32 = if (a.is_64) 64 else 32;
                        if (a.imm < 0 or a.imm >= max_shift) {
                            return .{ .err = .{ .pc = pc, .err = error.InvalidShiftAmount } };
                        }
                    }

                    const dst_idx = a.dst.index();
                    if (a.op == .mov) {
                        const val: i64 = if (a.is_64)
                            @as(i64, a.imm)
                        else
                            @as(i64, @as(u32, @bitCast(a.imm)));
                        st.regs[dst_idx] = RegState.knownScalar(val);
                    } else {
                        const cur = st.regs[dst_idx];
                        if (cur.kind == .uninit) {
                            return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                        }
                        if (cur.kind == .ptr_to_stack or cur.kind == .ptr_to_ctx) {
                            if (!a.is_64 or (a.op != .add and a.op != .sub)) {
                                return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            }
                            if (cur.has_ptr_off) {
                                const delta: i64 = if (a.op == .add) @as(i64, a.imm) else -@as(i64, a.imm);
                                const next_off: i64 = @as(i64, cur.ptr_off) + delta;
                                if (next_off >= std.math.minInt(i32) and next_off <= std.math.maxInt(i32)) {
                                    st.regs[dst_idx] = .{
                                        .kind = cur.kind,
                                        .has_ptr_off = true,
                                        .ptr_off = @intCast(next_off),
                                        .non_zero = true,
                                    };
                                } else {
                                    st.regs[dst_idx] = .{ .kind = cur.kind, .has_ptr_off = false, .non_zero = true };
                                }
                            }
                        } else if (a.op == .endian) {
                            const width: BswapWidth = switch (a.imm) {
                                16 => .bits16,
                                32 => .bits32,
                                64 => .bits64,
                                else => return .{ .err = .{ .pc = pc, .err = error.InvalidOpcode } },
                            };
                            const mode: BswapMode = if (a.is_64) .swap else .to_le;
                            if (cur.has_const) {
                                const swapped = applyBswap(@bitCast(cur.const_val), mode, width);
                                st.regs[dst_idx] = RegState.knownScalar(@bitCast(swapped));
                            } else {
                                st.regs[dst_idx] = RegState.unknownScalar();
                            }
                        } else {
                            // Scalar ALU with immediate
                            if (cur.has_const) {
                                const rhs: i64 = a.imm;
                                if (evalScalarAlu(a.op, a.is_64, cur.const_val, rhs)) |res| {
                                    st.regs[dst_idx] = RegState.knownScalar(res);
                                } else {
                                    st.regs[dst_idx] = RegState.unknownScalar();
                                }
                            } else {
                                if ((a.op == .and_op or a.op == .mul) and a.imm == 0) {
                                    st.regs[dst_idx] = RegState.knownScalar(0);
                                } else {
                                    var next = RegState.unknownScalar();
                                    if (a.op == .or_op and a.imm != 0) next.non_zero = true;
                                    st.regs[dst_idx] = next;
                                }
                            }
                        }
                    }
                    fallthrough = st;
                },

                .alu_reg => |a| {
                    if (a.dst.isReadOnly()) return .{ .err = .{ .pc = pc, .err = error.ReadOnlyRegisterModified } };
                    const src_st = st.regs[a.src.index()];
                    if (src_st.kind == .uninit) return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };

                    const dst_idx = a.dst.index();
                    if (a.op == .mov) {
                        if (a.is_64) {
                            st.regs[dst_idx] = src_st;
                        } else {
                            if (src_st.kind == .scalar and src_st.has_const) {
                                const zext: u64 = @as(u32, @truncate(@as(u64, @bitCast(src_st.const_val))));
                                st.regs[dst_idx] = RegState.knownScalar(@bitCast(zext));
                            } else {
                                st.regs[dst_idx] = RegState.unknownScalar();
                            }
                        }
                    } else {
                        const dst_st = st.regs[dst_idx];
                        if (dst_st.kind == .uninit) {
                            return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                        }

                        if (a.op == .div or a.op == .mod) {
                            if (src_st.kind != .scalar) {
                                return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            }
                            if (src_st.has_const) {
                                const denom: u64 = if (a.is_64)
                                    @bitCast(src_st.const_val)
                                else
                                    @as(u32, @truncate(@as(u64, @bitCast(src_st.const_val))));
                                if (denom == 0) {
                                    return .{ .err = .{ .pc = pc, .err = error.DivisionByZero } };
                                }
                                report.proved_nonzero_divs += 1;
                            } else if (src_st.non_zero and a.is_64) {
                                report.proved_nonzero_divs += 1;
                            } else if (options.require_proven_nonzero_div) {
                                return .{ .err = .{ .pc = pc, .err = error.DivisionByZero } };
                            }
                        }

                        if (a.op == .lsh or a.op == .rsh or a.op == .arsh) {
                            if (src_st.kind != .scalar) {
                                return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            }
                            if (src_st.has_const) {
                                // `w` operations read only the low half of the amount.
                                const amount: u64 = if (a.is_64)
                                    @bitCast(src_st.const_val)
                                else
                                    @as(u32, @truncate(@as(u64, @bitCast(src_st.const_val))));
                                const max_shift: u64 = if (a.is_64) 64 else 32;
                                if (amount >= max_shift) {
                                    return .{ .err = .{ .pc = pc, .err = error.InvalidShiftAmount } };
                                }
                            }
                        }

                        const dst_is_ptr = dst_st.kind == .ptr_to_stack or dst_st.kind == .ptr_to_ctx;
                        const src_is_ptr = src_st.kind == .ptr_to_stack or src_st.kind == .ptr_to_ctx;

                        if (dst_is_ptr and src_is_ptr) {
                            if (a.is_64 and a.op == .sub and dst_st.kind == src_st.kind) {
                                if (dst_st.has_ptr_off and src_st.has_ptr_off) {
                                    const diff: i64 = @as(i64, dst_st.ptr_off) - @as(i64, src_st.ptr_off);
                                    st.regs[dst_idx] = RegState.knownScalar(diff);
                                } else {
                                    st.regs[dst_idx] = RegState.unknownScalar();
                                }
                            } else {
                                return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            }
                        } else if (dst_is_ptr or src_is_ptr) {
                            if (!a.is_64) return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            if (dst_is_ptr and (a.op == .add or a.op == .sub)) {
                                if (dst_st.has_ptr_off and src_st.has_const) {
                                    const delta: i64 = if (a.op == .add) src_st.const_val else -%src_st.const_val;
                                    // 64-bit constants can push the sum past i64; that is out of range too.
                                    const next_off: i64 = std.math.add(i64, dst_st.ptr_off, delta) catch std.math.maxInt(i64);
                                    if (next_off >= std.math.minInt(i32) and next_off <= std.math.maxInt(i32)) {
                                        st.regs[dst_idx] = .{
                                            .kind = dst_st.kind,
                                            .has_ptr_off = true,
                                            .ptr_off = @intCast(next_off),
                                            .non_zero = true,
                                        };
                                    } else {
                                        st.regs[dst_idx] = .{ .kind = dst_st.kind, .has_ptr_off = false, .non_zero = true };
                                    }
                                } else {
                                    st.regs[dst_idx] = .{ .kind = dst_st.kind, .has_ptr_off = false, .non_zero = true };
                                }
                            } else if (src_is_ptr and a.op == .add) {
                                if (src_st.has_ptr_off and dst_st.has_const) {
                                    const next_off: i64 = std.math.add(i64, src_st.ptr_off, dst_st.const_val) catch std.math.maxInt(i64);
                                    if (next_off >= std.math.minInt(i32) and next_off <= std.math.maxInt(i32)) {
                                        st.regs[dst_idx] = .{
                                            .kind = src_st.kind,
                                            .has_ptr_off = true,
                                            .ptr_off = @intCast(next_off),
                                            .non_zero = true,
                                        };
                                    } else {
                                        st.regs[dst_idx] = .{ .kind = src_st.kind, .has_ptr_off = false, .non_zero = true };
                                    }
                                } else {
                                    st.regs[dst_idx] = .{ .kind = src_st.kind, .has_ptr_off = false, .non_zero = true };
                                }
                            } else {
                                return .{ .err = .{ .pc = pc, .err = error.InvalidPointerArithmetic } };
                            }
                        } else {
                            // Scalar + Scalar
                            if (dst_st.has_const and src_st.has_const) {
                                if (evalScalarAlu(a.op, a.is_64, dst_st.const_val, src_st.const_val)) |res| {
                                    st.regs[dst_idx] = RegState.knownScalar(res);
                                } else {
                                    st.regs[dst_idx] = RegState.unknownScalar();
                                }
                            } else if (a.dst == a.src and (a.op == .xor_op or a.op == .sub)) {
                                st.regs[dst_idx] = RegState.knownScalar(0);
                            } else {
                                var next = RegState.unknownScalar();
                                if (a.op == .or_op and (dst_st.provenNonZero(a.is_64) or src_st.provenNonZero(a.is_64))) next.non_zero = true;
                                st.regs[dst_idx] = next;
                            }
                        }
                    }
                    fallthrough = st;
                },

                .load => |l| {
                    if (l.dst.isReadOnly()) return .{ .err = .{ .pc = pc, .err = error.ReadOnlyRegisterModified } };
                    const loaded = verifyMemoryAccess(&st, l.src, l.off, l.size, false, null, options, &report) catch |err| {
                        return .{ .err = .{ .pc = pc, .err = err } };
                    };
                    st.regs[l.dst.index()] = loaded orelse RegState.unknownScalar();
                    fallthrough = st;
                },

                .store_imm => |s| {
                    _ = verifyMemoryAccess(&st, s.dst, s.off, s.size, true, null, options, &report) catch |err| {
                        return .{ .err = .{ .pc = pc, .err = err } };
                    };
                    fallthrough = st;
                },

                .store_reg => |s| {
                    const val_st = st.regs[s.src.index()];
                    if (val_st.kind == .uninit) return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                    _ = verifyMemoryAccess(&st, s.dst, s.off, s.size, true, val_st, options, &report) catch |err| {
                        return .{ .err = .{ .pc = pc, .err = err } };
                    };
                    fallthrough = st;
                },

                .jump => |j| {
                    report.branch_count += 1;
                    const target = pc + 1 + @as(usize, @intCast(j.off));
                    pending.mergeInto(target, st) catch |err| {
                        return .{ .err = .{ .pc = pc, .err = err } };
                    };
                    fallthrough = null;
                },

                .branch_imm, .branch32_imm => |b| {
                    const is_32 = (insn == .branch32_imm);
                    const dst_st = st.regs[b.dst.index()];
                    if (dst_st.kind == .uninit) return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                    report.branch_count += 1;
                    const target = pc + 1 + @as(usize, @intCast(b.off));

                    if (dst_st.kind == .scalar and dst_st.has_const) {
                        const rhs_u64: u64 = @bitCast(@as(i64, b.imm));
                        const cond = evalBranchCond(b.op, is_32, @bitCast(dst_st.const_val), rhs_u64);
                        if (cond) {
                            pending.mergeInto(target, st) catch |err| {
                                return .{ .err = .{ .pc = pc, .err = err } };
                            };
                            fallthrough = null;
                        } else {
                            fallthrough = st;
                        }
                    } else {
                        var taken_st = st;
                        var fall_st = st;
                        refineBranchImm(b.op, is_32, dst_st, b.imm, &taken_st.regs[b.dst.index()], &fall_st.regs[b.dst.index()]);
                        pending.mergeInto(target, taken_st) catch |err| {
                            return .{ .err = .{ .pc = pc, .err = err } };
                        };
                        fallthrough = fall_st;
                    }
                },

                .branch_reg, .branch32_reg => |b| {
                    const is_32 = (insn == .branch32_reg);
                    const dst_st = st.regs[b.dst.index()];
                    const src_st = st.regs[b.src.index()];
                    if (dst_st.kind == .uninit or src_st.kind == .uninit) {
                        return .{ .err = .{ .pc = pc, .err = error.UninitializedRegisterRead } };
                    }
                    report.branch_count += 1;
                    const target = pc + 1 + @as(usize, @intCast(b.off));

                    if (dst_st.kind == .scalar and src_st.kind == .scalar and dst_st.has_const and src_st.has_const) {
                        const cond = evalBranchCond(b.op, is_32, @bitCast(dst_st.const_val), @bitCast(src_st.const_val));
                        if (cond) {
                            pending.mergeInto(target, st) catch |err| {
                                return .{ .err = .{ .pc = pc, .err = err } };
                            };
                            fallthrough = null;
                        } else {
                            fallthrough = st;
                        }
                    } else {
                        var taken_st = st;
                        var fall_st = st;
                        refineBranchReg(
                            b.op,
                            is_32,
                            dst_st,
                            src_st,
                            &taken_st.regs[b.dst.index()],
                            &taken_st.regs[b.src.index()],
                            &fall_st.regs[b.dst.index()],
                            &fall_st.regs[b.src.index()],
                        );
                        pending.mergeInto(target, taken_st) catch |err| {
                            return .{ .err = .{ .pc = pc, .err = err } };
                        };
                        fallthrough = fall_st;
                    }
                },

                .call => {
                    report.helper_calls += 1;
                    // Helper calls return scalar in R0 and clobber R1-R5; R6-R10 and stack survive.
                    st.regs[0] = RegState.unknownScalar();
                    st.regs[1] = .uninit;
                    st.regs[2] = .uninit;
                    st.regs[3] = .uninit;
                    st.regs[4] = .uninit;
                    st.regs[5] = .uninit;
                    fallthrough = st;
                },
            }
        }

        // If any path falls off the end of the program without hitting `exit`, reject.
        if (fallthrough != null or report.exit_count == 0) {
            return .{ .err = .{ .pc = insns.len - 1, .err = error.MissingExitInstruction } };
        }

        report.exit_r0_const = exit_r0_val;
        return .{ .ok = report };
    }

    /// Analyze an instruction slice and return detailed CFG / stack / register verification metrics.
    pub fn analyze(insns: []const Insn, options: VerifyOptions) VerifierError!VerifyReport {
        return switch (diagnose(insns, options)) {
            .ok => |rep| rep,
            .err => |d| d.err,
        };
    }

    /// Verify an instruction slice using default verification options (backward-compatible entrypoint).
    pub fn verify(insns: []const Insn) VerifierError!void {
        _ = try analyze(insns, .{});
    }

    /// Verify an instruction slice with custom options.
    pub fn verifyWithOptions(insns: []const Insn, options: VerifyOptions) VerifierError!void {
        _ = try analyze(insns, options);
    }

    /// Decode and verify raw little-endian RFC 9669 eBPF bytecode directly without heap allocation.
    pub fn verifyBytes(bytes: []const u8, options: VerifyOptions) (CodecError || VerifierError)!VerifyReport {
        if (bytes.len == 0) return error.ProgramEmpty;
        var insn_buf: [max_program_insns]Insn = undefined;
        const count = try decodeBytes(bytes, &insn_buf);
        return try analyze(insn_buf[0..count], options);
    }

    /// Comptime verification function that evaluates program safety at compile time.
    pub fn comptimeVerify(comptime insns: []const Insn) void {
        comptime {
            @setEvalBranchQuota(500_000);
            verify(insns) catch |err| {
                @compileError("Corundum eBPF verification failed: " ++ @errorName(err));
            };
        }
    }

    /// Comptime analysis returning the verified `VerifyReport` at compile time.
    pub fn comptimeAnalyze(comptime insns: []const Insn, comptime options: VerifyOptions) VerifyReport {
        comptime {
            @setEvalBranchQuota(500_000);
            return analyze(insns, options) catch |err| {
                @compileError("Corundum eBPF verification failed: " ++ @errorName(err));
            };
        }
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

test "RFC 9669 memory size bits match Linux eBPF specification" {
    const ld_u8 = (Insn{ .load = .{ .dst = .r0, .src = .r1, .off = 0, .size = 0 } }).encode();
    const ld_u16 = (Insn{ .load = .{ .dst = .r0, .src = .r1, .off = 0, .size = 1 } }).encode();
    const ld_u32 = (Insn{ .load = .{ .dst = .r0, .src = .r1, .off = 0, .size = 2 } }).encode();
    const ld_u64 = (Insn{ .load = .{ .dst = .r0, .src = .r1, .off = 0, .size = 3 } }).encode();

    try std.testing.expectEqual(@as(u8, 0x71), ld_u8.opcode); // LDX | MEM | B
    try std.testing.expectEqual(@as(u8, 0x69), ld_u16.opcode); // LDX | MEM | H
    try std.testing.expectEqual(@as(u8, 0x61), ld_u32.opcode); // LDX | MEM | W
    try std.testing.expectEqual(@as(u8, 0x79), ld_u64.opcode); // LDX | MEM | DW

    const st_u8 = (Insn{ .store_imm = .{ .dst = .r10, .off = -1, .imm = 1, .size = 0 } }).encode();
    const st_u32 = (Insn{ .store_imm = .{ .dst = .r10, .off = -4, .imm = 1, .size = 2 } }).encode();
    const stx_u64 = (Insn{ .store_reg = .{ .dst = .r10, .src = .r0, .off = -8, .size = 3 } }).encode();

    try std.testing.expectEqual(@as(u8, 0x72), st_u8.opcode);
    try std.testing.expectEqual(@as(u8, 0x62), st_u32.opcode);
    try std.testing.expectEqual(@as(u8, 0x7b), stx_u64.opcode);
}

test "encodeBytes and decodeBytes round-trip including wide ld_imm64 and jmp32" {
    const prog = [_]Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 0, .size = 2 } },
        .{ .branch32_imm = .{ .op = .jeq, .dst = .r2, .imm = 0, .off = 2 } },
        .{ .ld_imm64 = .{ .dst = .r0, .imm = 0x1122_3344_5566_7788 } },
        .{ .jump = .{ .off = 1 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 7 } },
        .{ .bswap = .{ .dst = .r0, .mode = .to_be, .width = .bits32 } },
        .exit,
    };

    // 7 logical instructions, 1 of which is ld_imm64 => 8 raw slots = 64 bytes
    try std.testing.expectEqual(@as(usize, 8), encodedSlotCount(&prog));
    var byte_buf: [64]u8 = undefined;
    const written = try encodeBytes(&prog, &byte_buf);
    try std.testing.expectEqual(@as(usize, 64), written);

    // Check raw branch offset at slot 1 jumped across 2-slot ld_imm64 + 1-slot jump = 3 raw slots!
    const raw_branch = RawInsn.fromBytes(byte_buf[8..16]);
    try std.testing.expectEqual(@as(i16, 3), raw_branch.off);

    var decoded: [16]Insn = undefined;
    const dec_count = try decodeBytes(byte_buf[0..written], &decoded);
    try std.testing.expectEqual(prog.len, dec_count);
    for (prog, 0..) |expected, i| {
        try std.testing.expectEqual(expected, decoded[i]);
    }

    const rep = try Verifier.verifyBytes(byte_buf[0..written], .{});
    try std.testing.expectEqual(@as(usize, 7), rep.insn_count);
    try std.testing.expectEqual(@as(usize, 8), rep.encoded_slots);
    try std.testing.expect(rep.uses_ctx);
}

test "decoder rejects jump targeting continuation slot of ld_imm64" {
    const raw = [_]RawInsn{
        .{ .opcode = 0x05, .dst = 0, .src = 0, .off = 1, .imm = 0 }, // jump to slot 2 (mid-ld_imm64!)
        .{ .opcode = 0x18, .dst = 0, .src = 0, .off = 0, .imm = 1 }, // slot 1: ld_imm64 lo
        .{ .opcode = 0x00, .dst = 0, .src = 0, .off = 0, .imm = 2 }, // slot 2: ld_imm64 hi
        .{ .opcode = 0x95, .dst = 0, .src = 0, .off = 0, .imm = 0 }, // slot 3: exit
    };
    var out: [8]Insn = undefined;
    try std.testing.expectError(error.JumpIntoWideInstruction, decodeProgram(&raw, &out));
}

test "path-sensitive verifier catches uninitialized R0 on one branch arm" {
    const prog = [_]Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 0, .size = 2 } },
        .{ .branch_imm = .{ .op = .jeq, .dst = .r2, .imm = 0, .off = 1 } }, // skips R0 init!
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 1 } },
        .exit,
    };
    try std.testing.expectError(error.UninitializedRegisterRead, Verifier.verify(&prog));
}

test "path-sensitive verifier catches fallthrough off program end without exit" {
    const prog = [_]Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 0, .size = 2 } },
        .{ .branch_imm = .{ .op = .jeq, .dst = .r2, .imm = 0, .off = 2 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 1 } },
        .exit,
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 2 } }, // missing exit!
    };
    try std.testing.expectError(error.MissingExitInstruction, Verifier.verify(&prog));
}

test "stack bounds, uninitialized stack read, and stack pointer spill tracking" {
    // Out-of-bounds positive stack offset
    const oob_pos = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .store_imm = .{ .dst = .r10, .off = 0, .imm = 1, .size = 3 } },
        .exit,
    };
    try std.testing.expectError(error.StackOutOfBounds, Verifier.verify(&oob_pos));

    // Out-of-bounds below -512
    const oob_neg = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .store_imm = .{ .dst = .r10, .off = -520, .imm = 1, .size = 3 } },
        .exit,
    };
    try std.testing.expectError(error.StackOutOfBounds, Verifier.verify(&oob_neg));

    // Reading uninitialized stack slot
    const uninit_stack = [_]Insn{
        .{ .load = .{ .dst = .r0, .src = .r10, .off = -8, .size = 3 } },
        .exit,
    };
    try std.testing.expectError(error.UninitializedStackRead, Verifier.verify(&uninit_stack));

    // Spilling R1 (ptr_to_ctx) across a helper call and reloading it safely
    const spill_prog = [_]Insn{
        .{ .store_reg = .{ .dst = .r10, .src = .r1, .off = -8, .size = 3 } },
        .{ .call = .{ .func_id = 5 } }, // clobbers R1..R5
        .{ .load = .{ .dst = .r2, .src = .r10, .off = -8, .size = 3 } }, // reloads ptr_to_ctx!
        .{ .load = .{ .dst = .r0, .src = .r2, .off = 4, .size = 2 } }, // valid ctx read!
        .exit,
    };
    const rep = try Verifier.analyze(&spill_prog, .{ .ctx_size = 16 });
    try std.testing.expectEqual(@as(u16, 8), rep.max_stack_depth);
    try std.testing.expectEqual(@as(usize, 1), rep.helper_calls);
    try std.testing.expect(rep.uses_ctx);
}

test "branch predicate refinement proves register division safe" {
    const guarded_div = [_]Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 0, .size = 2 } },
        .{ .branch_imm = .{ .op = .jeq, .dst = .r2, .imm = 0, .off = 3 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 100 } },
        .{ .alu_reg = .{ .op = .div, .is_64 = true, .dst = .r0, .src = .r2 } }, // R2 proven non-zero!
        .exit,
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .exit,
    };
    const rep = try Verifier.analyze(&guarded_div, .{ .require_proven_nonzero_div = true });
    try std.testing.expectEqual(@as(usize, 1), rep.proved_nonzero_divs);
    try std.testing.expectEqual(@as(usize, 2), rep.exit_count);

    // Unguarded register division fails in strict mode
    const unguarded_div = [_]Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 0, .size = 2 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 100 } },
        .{ .alu_reg = .{ .op = .div, .is_64 = true, .dst = .r0, .src = .r2 } },
        .exit,
    };
    try std.testing.expectError(
        error.DivisionByZero,
        Verifier.verifyWithOptions(&unguarded_div, .{ .require_proven_nonzero_div = true }),
    );

    // Known-zero register division always fails even in default mode
    const zero_reg_div = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r2, .imm = 0 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 100 } },
        .{ .alu_reg = .{ .op = .div, .is_64 = true, .dst = .r0, .src = .r2 } },
        .exit,
    };
    try std.testing.expectError(error.DivisionByZero, Verifier.verify(&zero_reg_div));
}

test "verifier rejects invalid register, scalar deref, invalid shift, and read-only ctx write" {
    const bad_reg = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = @fromBackingInt(@intCast(12)), .imm = 0 } },
        .exit,
    };
    try std.testing.expectError(error.InvalidRegister, Verifier.verify(&bad_reg));

    const scalar_deref = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r2, .imm = 1024 } },
        .{ .load = .{ .dst = .r0, .src = .r2, .off = 0, .size = 2 } },
        .exit,
    };
    try std.testing.expectError(error.InvalidPointerDereference, Verifier.verify(&scalar_deref));

    const bad_shift = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 1 } },
        .{ .alu_imm = .{ .op = .lsh, .is_64 = false, .dst = .r0, .imm = 32 } },
        .exit,
    };
    try std.testing.expectError(error.InvalidShiftAmount, Verifier.verify(&bad_shift));

    const ctx_write = [_]Insn{
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r0, .imm = 0 } },
        .{ .store_imm = .{ .dst = .r1, .off = 0, .imm = 1, .size = 2 } },
        .exit,
    };
    try std.testing.expectError(error.InvalidPointerDereference, Verifier.verify(&ctx_write));
}
