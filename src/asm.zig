// Copyright (c) 2026 jk9576. All rights reserved.
// Corundum: Comptime-Verified eBPF Bytecode Assembler & CFG Verifier
// Licensed under the MIT License.

const std = @import("std");
const ebpf = @import("ebpf.zig");

pub const AssembleError = error{
    UnexpectedToken,
    UnknownMnemonic,
    InvalidRegister,
    InvalidImmediate,
    InvalidMemoryOperand,
    InvalidOperator,
    UndefinedLabel,
    DuplicateLabel,
    TooManyLabels,
    TooManyInstructions,
    BufferTooSmall,
    OffsetOutOfRange,
    MismatchedRegisterWidth,
    InvalidBswapOperand,
    EmptyProgram,
};

pub const ParseDiagnostic = struct {
    line: usize,
    err: AssembleError,
};

pub const AssembleOutcome = union(enum) {
    ok: usize,
    err: ParseDiagnostic,
};

const max_labels: usize = 512;

const LabelEntry = struct {
    name: []const u8,
    pc: usize,
};

const PendingFixup = struct {
    insn_idx: usize,
    /// Null: a numeric offset, already in the instruction but counted in slots.
    label: ?[]const u8,
    line: usize,
};

const HelperAlias = struct {
    name: []const u8,
    id: i32,
};

const helper_aliases = [_]HelperAlias{
    .{ .name = "bpf_map_lookup_elem", .id = 1 },
    .{ .name = "bpf_map_update_elem", .id = 2 },
    .{ .name = "bpf_map_delete_elem", .id = 3 },
    .{ .name = "bpf_probe_read", .id = 4 },
    .{ .name = "bpf_ktime_get_ns", .id = 5 },
    .{ .name = "bpf_trace_printk", .id = 6 },
    .{ .name = "bpf_get_prandom_u32", .id = 7 },
    .{ .name = "bpf_get_smp_processor_id", .id = 8 },
    .{ .name = "bpf_skb_store_bytes", .id = 9 },
    .{ .name = "bpf_l3_csum_replace", .id = 10 },
    .{ .name = "bpf_l4_csum_replace", .id = 11 },
    .{ .name = "bpf_tail_call", .id = 12 },
    .{ .name = "bpf_clone_redirect", .id = 13 },
    .{ .name = "bpf_get_current_pid_tgid", .id = 14 },
    .{ .name = "bpf_get_current_uid_gid", .id = 15 },
    .{ .name = "bpf_get_current_comm", .id = 16 },
};

fn trimSpaces(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn stripComment(line: []const u8) []const u8 {
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        if (line[i] == ';' or line[i] == '#') return line[0..i];
        if (line[i] == '/' and i + 1 < line.len and line[i + 1] == '/') return line[0..i];
    }
    return line;
}

fn isIdentStart(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
}

fn isIdentChar(c: u8) bool {
    return isIdentStart(c) or (c >= '0' and c <= '9') or c == '.' or c == '-';
}

fn isValidLabelName(name: []const u8) bool {
    if (name.len == 0 or !isIdentStart(name[0])) return false;
    for (name[1..]) |c| {
        if (!isIdentChar(c)) return false;
    }
    return true;
}

const ParsedReg = struct {
    reg: ebpf.Reg,
    is_64: bool,
};

fn parseReg(tok: []const u8) ?ParsedReg {
    if (tok.len < 2 or tok.len > 3) return null;
    const is_64 = switch (tok[0]) {
        'r', 'R' => true,
        'w', 'W' => false,
        else => return null,
    };
    for (tok[1..]) |c| if (c < '0' or c > '9') return null;
    if (tok.len == 3 and tok[1] == '0') return null; // no "r01"
    const num = std.fmt.parseUnsigned(u8, tok[1..], 10) catch return null;
    if (num > 10) return null;
    return .{ .reg = @fromBackingInt(@intCast(num)), .is_64 = is_64 };
}

/// Digits only, without the `_` separators Zig would accept. A leading zero means
/// octal, as in LLVM and GNU as.
fn parseDecimal(tok: []const u8) AssembleError!i64 {
    const digits = if (tok.len > 0 and (tok[0] == '-' or tok[0] == '+')) tok[1..] else tok;
    for (digits) |c| if (c < '0' or c > '9') return error.InvalidImmediate;
    const base: u8 = if (digits.len > 1 and digits[0] == '0') 8 else 10;
    return std.fmt.parseInt(i64, tok, base) catch return error.InvalidImmediate;
}

fn parseImm32(tok: []const u8) AssembleError!i32 {
    if (tok.len == 0 or std.mem.findScalar(u8, tok, '_') != null) return error.InvalidImmediate;
    if (std.mem.startsWith(u8, tok, "0x") or std.mem.startsWith(u8, tok, "0X")) {
        const u = std.fmt.parseUnsigned(u32, tok[2..], 16) catch return error.InvalidImmediate;
        return @bitCast(u);
    }
    if (std.mem.startsWith(u8, tok, "-0x") or std.mem.startsWith(u8, tok, "-0X")) {
        const mag = std.fmt.parseUnsigned(u64, tok[3..], 16) catch return error.InvalidImmediate;
        if (mag > 0x8000_0000) return error.InvalidImmediate;
        if (mag == 0x8000_0000) return std.math.minInt(i32);
        return -@as(i32, @intCast(mag));
    }
    const val = try parseDecimal(tok);
    if (val < std.math.minInt(i32) or val > std.math.maxInt(i32)) return error.InvalidImmediate;
    return @intCast(val);
}

fn parseImm64(tok: []const u8) AssembleError!i64 {
    if (tok.len == 0 or std.mem.findScalar(u8, tok, '_') != null) return error.InvalidImmediate;
    if (std.mem.startsWith(u8, tok, "0x") or std.mem.startsWith(u8, tok, "0X")) {
        const u = std.fmt.parseUnsigned(u64, tok[2..], 16) catch return error.InvalidImmediate;
        return @bitCast(u);
    }
    if (std.mem.startsWith(u8, tok, "-0x") or std.mem.startsWith(u8, tok, "-0X")) {
        const mag = std.fmt.parseUnsigned(u64, tok[3..], 16) catch return error.InvalidImmediate;
        if (mag > 0x8000_0000_0000_0000) return error.InvalidImmediate;
        if (mag == 0x8000_0000_0000_0000) return std.math.minInt(i64);
        return -@as(i64, @intCast(mag));
    }
    return parseDecimal(tok);
}

fn parseHelperId(tok: []const u8) AssembleError!i32 {
    for (helper_aliases) |alias| {
        if (std.mem.eql(u8, tok, alias.name)) return alias.id;
    }
    return parseImm32(tok);
}

const JumpTarget = union(enum) {
    rel: i16,
    label: []const u8,
};

fn parseJumpTarget(tok: []const u8) AssembleError!JumpTarget {
    if (tok.len == 0) return error.UnexpectedToken;
    if (tok[0] == '+' or tok[0] == '-' or (tok[0] >= '0' and tok[0] <= '9')) {
        const s = if (tok[0] == '+') tok[1..] else tok;
        const off = std.math.cast(i16, parseImm32(s) catch return error.OffsetOutOfRange) orelse return error.OffsetOutOfRange;
        return .{ .rel = off };
    }
    if (!isValidLabelName(tok)) return error.UnexpectedToken;
    return .{ .label = tok };
}

const MemOperand = struct {
    base: ebpf.Reg,
    off: i16,
    size: u2,
};

/// Parse `*(u8|u16|u32|u64 *)(rN [+|- off])`
fn parseMemOperand(raw: []const u8) AssembleError!MemOperand {
    const s = trimSpaces(raw);
    if (!std.mem.startsWith(u8, s, "*(")) return error.InvalidMemoryOperand;
    const close_type = std.mem.indexOfScalar(u8, s, ')') orelse return error.InvalidMemoryOperand;
    const type_part = trimSpaces(s[2..close_type]);

    // Expect `<u8|u16|u32|u64> *`
    if (type_part.len < 3 or type_part[type_part.len - 1] != '*') return error.InvalidMemoryOperand;
    const width_str = trimSpaces(type_part[0 .. type_part.len - 1]);
    const size: u2 = if (std.mem.eql(u8, width_str, "u8"))
        0
    else if (std.mem.eql(u8, width_str, "u16"))
        1
    else if (std.mem.eql(u8, width_str, "u32"))
        2
    else if (std.mem.eql(u8, width_str, "u64"))
        3
    else
        return error.InvalidMemoryOperand;

    const rest = trimSpaces(s[close_type + 1 ..]);
    if (rest.len < 4 or rest[0] != '(' or rest[rest.len - 1] != ')') return error.InvalidMemoryOperand;
    const inner = trimSpaces(rest[1 .. rest.len - 1]);

    // Split `rN` and optional `+ off` or `- off`
    var split_idx: ?usize = null;
    for (inner, 0..) |c, i| {
        if (i > 0 and (c == '+' or c == '-')) {
            split_idx = i;
            break;
        }
    }

    if (split_idx) |idx| {
        const base_tok = trimSpaces(inner[0..idx]);
        const base_reg = parseReg(base_tok) orelse return error.InvalidRegister;
        if (!base_reg.is_64) return error.MismatchedRegisterWidth;
        const sign: i64 = if (inner[idx] == '-') -1 else 1;
        const off_tok = trimSpaces(inner[idx + 1 ..]);
        const mag = parseImm32(off_tok) catch return error.InvalidMemoryOperand;
        const off32 = sign * mag;
        if (off32 < std.math.minInt(i16) or off32 > std.math.maxInt(i16)) return error.OffsetOutOfRange;
        return .{ .base = base_reg.reg, .off = @intCast(off32), .size = size };
    } else {
        const base_reg = parseReg(inner) orelse return error.InvalidRegister;
        if (!base_reg.is_64) return error.MismatchedRegisterWidth;
        return .{ .base = base_reg.reg, .off = 0, .size = size };
    }
}

fn parseCmpOp(tok: []const u8) ?ebpf.JmpOp {
    if (std.mem.eql(u8, tok, "==")) return .jeq;
    if (std.mem.eql(u8, tok, "!=")) return .jne;
    if (std.mem.eql(u8, tok, ">")) return .jgt;
    if (std.mem.eql(u8, tok, ">=")) return .jge;
    if (std.mem.eql(u8, tok, "<")) return .jlt;
    if (std.mem.eql(u8, tok, "<=")) return .jle;
    if (std.mem.eql(u8, tok, "s>")) return .jsgt;
    if (std.mem.eql(u8, tok, "s>=")) return .jsge;
    if (std.mem.eql(u8, tok, "s<")) return .jslt;
    if (std.mem.eql(u8, tok, "s<=")) return .jsle;
    if (std.mem.eql(u8, tok, "&")) return .jset;
    return null;
}

fn parseAluOp(tok: []const u8) ?ebpf.AluOp {
    if (std.mem.eql(u8, tok, "=")) return .mov;
    if (std.mem.eql(u8, tok, "+=")) return .add;
    if (std.mem.eql(u8, tok, "-=")) return .sub;
    if (std.mem.eql(u8, tok, "*=")) return .mul;
    if (std.mem.eql(u8, tok, "/=")) return .div;
    if (std.mem.eql(u8, tok, "%=")) return .mod;
    if (std.mem.eql(u8, tok, "|=")) return .or_op;
    if (std.mem.eql(u8, tok, "&=")) return .and_op;
    if (std.mem.eql(u8, tok, "^=")) return .xor_op;
    if (std.mem.eql(u8, tok, "<<=")) return .lsh;
    if (std.mem.eql(u8, tok, ">>=")) return .rsh;
    if (std.mem.eql(u8, tok, "s>>=")) return .arsh;
    return null;
}

const BswapSpec = struct {
    mode: ebpf.BswapMode,
    width: ebpf.BswapWidth,
};

fn parseBswapSpec(tok: []const u8) ?BswapSpec {
    if (std.mem.eql(u8, tok, "le16")) return .{ .mode = .to_le, .width = .bits16 };
    if (std.mem.eql(u8, tok, "le32")) return .{ .mode = .to_le, .width = .bits32 };
    if (std.mem.eql(u8, tok, "le64")) return .{ .mode = .to_le, .width = .bits64 };
    if (std.mem.eql(u8, tok, "be16")) return .{ .mode = .to_be, .width = .bits16 };
    if (std.mem.eql(u8, tok, "be32")) return .{ .mode = .to_be, .width = .bits32 };
    if (std.mem.eql(u8, tok, "be64")) return .{ .mode = .to_be, .width = .bits64 };
    if (std.mem.eql(u8, tok, "bswap16")) return .{ .mode = .swap, .width = .bits16 };
    if (std.mem.eql(u8, tok, "bswap32")) return .{ .mode = .swap, .width = .bits32 };
    if (std.mem.eql(u8, tok, "bswap64")) return .{ .mode = .swap, .width = .bits64 };
    return null;
}

fn nextToken(rest: *[]const u8) ?[]const u8 {
    const s = trimSpaces(rest.*);
    if (s.len == 0) {
        rest.* = s;
        return null;
    }
    var end: usize = 0;
    while (end < s.len and s[end] != ' ' and s[end] != '\t') : (end += 1) {}
    rest.* = trimSpaces(s[end..]);
    return s[0..end];
}

const ParsedLine = struct {
    insn: ebpf.Insn,
    fixup_label: ?[]const u8 = null,
};

fn parseStatement(stmt: []const u8) AssembleError!ParsedLine {
    const s = trimSpaces(stmt);
    if (std.mem.eql(u8, s, "exit")) {
        return .{ .insn = .exit };
    }

    var cursor = s;
    const first = nextToken(&cursor) orelse return error.UnexpectedToken;

    if (std.mem.eql(u8, first, "call")) {
        const target = nextToken(&cursor) orelse return error.UnexpectedToken;
        if (cursor.len != 0) return error.UnexpectedToken;
        return .{ .insn = .{ .call = .{ .func_id = try parseHelperId(target) } } };
    }

    if (std.mem.eql(u8, first, "goto") or std.mem.eql(u8, first, "ja")) {
        const target_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
        if (cursor.len != 0) return error.UnexpectedToken;
        const target = try parseJumpTarget(target_tok);
        return switch (target) {
            .rel => |off| .{ .insn = .{ .jump = .{ .off = off } } },
            .label => |lbl| .{ .insn = .{ .jump = .{ .off = 0 } }, .fixup_label = lbl },
        };
    }

    if (std.mem.eql(u8, first, "if")) {
        const dst_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
        const cmp_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
        const rhs_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
        const goto_kw = nextToken(&cursor) orelse return error.UnexpectedToken;
        const target_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
        if (cursor.len != 0) return error.UnexpectedToken;
        if (!std.mem.eql(u8, goto_kw, "goto")) return error.UnexpectedToken;

        const dst = parseReg(dst_tok) orelse return error.InvalidRegister;
        const op = parseCmpOp(cmp_tok) orelse return error.InvalidOperator;
        const target = try parseJumpTarget(target_tok);
        const off: i16 = switch (target) {
            .rel => |o| o,
            .label => 0,
        };
        const lbl: ?[]const u8 = switch (target) {
            .rel => null,
            .label => |l| l,
        };

        if (parseReg(rhs_tok)) |src| {
            if (src.is_64 != dst.is_64) return error.MismatchedRegisterWidth;
            const insn: ebpf.Insn = if (dst.is_64)
                .{ .branch_reg = .{ .op = op, .dst = dst.reg, .src = src.reg, .off = off } }
            else
                .{ .branch32_reg = .{ .op = op, .dst = dst.reg, .src = src.reg, .off = off } };
            return .{ .insn = insn, .fixup_label = lbl };
        } else {
            const imm = try parseImm32(rhs_tok);
            const insn: ebpf.Insn = if (dst.is_64)
                .{ .branch_imm = .{ .op = op, .dst = dst.reg, .imm = imm, .off = off } }
            else
                .{ .branch32_imm = .{ .op = op, .dst = dst.reg, .imm = imm, .off = off } };
            return .{ .insn = insn, .fixup_label = lbl };
        }
    }

    // Store instruction: `*(uXX *)(rD +/- off) = rS | imm`
    if (s[0] == '*') {
        const eq_idx = std.mem.indexOfScalar(u8, s, '=') orelse return error.InvalidMemoryOperand;
        const lhs_mem = try parseMemOperand(s[0..eq_idx]);
        const rhs_tok = trimSpaces(s[eq_idx + 1 ..]);
        if (rhs_tok.len == 0) return error.UnexpectedToken;
        if (parseReg(rhs_tok)) |src| {
            // Stores of up to 32 bits may name the source `wN` (clang -mcpu=v3); the encoding is the same.
            if (!src.is_64 and lhs_mem.size == 3) return error.MismatchedRegisterWidth;
            return .{ .insn = .{ .store_reg = .{
                .dst = lhs_mem.base,
                .src = src.reg,
                .off = lhs_mem.off,
                .size = lhs_mem.size,
            } } };
        } else {
            const imm = try parseImm32(rhs_tok);
            return .{ .insn = .{ .store_imm = .{
                .dst = lhs_mem.base,
                .off = lhs_mem.off,
                .imm = imm,
                .size = lhs_mem.size,
            } } };
        }
    }

    // Register-destination statement: load, bswap, neg, ld_imm64, or ALU
    const dst = parseReg(first) orelse return error.UnknownMnemonic;
    const op_tok = nextToken(&cursor) orelse return error.UnexpectedToken;
    const alu_op = parseAluOp(op_tok) orelse return error.InvalidOperator;
    const rhs_full = trimSpaces(cursor);
    if (rhs_full.len == 0) return error.UnexpectedToken;

    if (alu_op == .mov) {
        // Memory load: `rD = *(uXX *)(rS +/- off)`
        if (rhs_full[0] == '*') {
            const mem = try parseMemOperand(rhs_full);
            if (!dst.is_64 and mem.size == 3) return error.MismatchedRegisterWidth;
            return .{ .insn = .{ .load = .{
                .dst = dst.reg,
                .src = mem.base,
                .off = mem.off,
                .size = mem.size,
            } } };
        }

        // Unary negation: `rD = -rD` or `wD = -wD`
        if (rhs_full.len >= 3 and rhs_full[0] == '-' and (rhs_full[1] == 'r' or rhs_full[1] == 'w' or rhs_full[1] == 'R' or rhs_full[1] == 'W')) {
            const neg_reg = parseReg(rhs_full[1..]) orelse return error.InvalidRegister;
            if (neg_reg.reg != dst.reg or neg_reg.is_64 != dst.is_64) return error.MismatchedRegisterWidth;
            return .{ .insn = .{ .alu_imm = .{
                .op = .neg,
                .is_64 = dst.is_64,
                .dst = dst.reg,
                .imm = 0,
            } } };
        }

        // Byte swap: `rD = be32 rD` / `le16` / `bswap64`
        var rhs_cursor = rhs_full;
        const rhs_first = nextToken(&rhs_cursor) orelse return error.UnexpectedToken;
        if (parseBswapSpec(rhs_first)) |spec| {
            if (!dst.is_64) return error.MismatchedRegisterWidth;
            const operand_tok = nextToken(&rhs_cursor) orelse return error.InvalidBswapOperand;
            if (rhs_cursor.len != 0) return error.UnexpectedToken;
            const op_reg = parseReg(operand_tok) orelse return error.InvalidRegister;
            if (!op_reg.is_64 or op_reg.reg != dst.reg) return error.InvalidBswapOperand;
            return .{ .insn = .{ .bswap = .{
                .dst = dst.reg,
                .mode = spec.mode,
                .width = spec.width,
            } } };
        }

        // Explicit 64-bit wide immediate: `rD = <imm64> ll`
        if (rhs_cursor.len > 0) {
            const suffix = nextToken(&rhs_cursor) orelse return error.UnexpectedToken;
            if (rhs_cursor.len != 0 or !std.mem.eql(u8, suffix, "ll")) return error.UnexpectedToken;
            if (!dst.is_64) return error.MismatchedRegisterWidth;
            const imm64 = try parseImm64(rhs_first);
            return .{ .insn = .{ .ld_imm64 = .{ .dst = dst.reg, .imm = imm64 } } };
        }

        // Register mov: `rD = rS` or `wD = wS`
        if (parseReg(rhs_first)) |src| {
            if (src.is_64 != dst.is_64) return error.MismatchedRegisterWidth;
            return .{ .insn = .{ .alu_reg = .{
                .op = .mov,
                .is_64 = dst.is_64,
                .dst = dst.reg,
                .src = src.reg,
            } } };
        }

        // Immediate mov: auto-promote to `ld_imm64` when 64-bit literal exceeds i32
        if (parseImm32(rhs_first)) |imm32| {
            return .{ .insn = .{ .alu_imm = .{
                .op = .mov,
                .is_64 = dst.is_64,
                .dst = dst.reg,
                .imm = imm32,
            } } };
        } else |_| {
            if (!dst.is_64) return error.InvalidImmediate;
            const imm64 = try parseImm64(rhs_first);
            return .{ .insn = .{ .ld_imm64 = .{ .dst = dst.reg, .imm = imm64 } } };
        }
    }

    // Compound ALU: `rD <op>= rS | imm`
    var rhs_cursor = rhs_full;
    const rhs_tok = nextToken(&rhs_cursor) orelse return error.UnexpectedToken;
    if (rhs_cursor.len != 0) return error.UnexpectedToken;

    if (parseReg(rhs_tok)) |src| {
        if (src.is_64 != dst.is_64) return error.MismatchedRegisterWidth;
        return .{ .insn = .{ .alu_reg = .{
            .op = alu_op,
            .is_64 = dst.is_64,
            .dst = dst.reg,
            .src = src.reg,
        } } };
    } else {
        const imm32 = try parseImm32(rhs_tok);
        return .{ .insn = .{ .alu_imm = .{
            .op = alu_op,
            .is_64 = dst.is_64,
            .dst = dst.reg,
            .imm = imm32,
        } } };
    }
}

pub const Assembler = struct {
    /// Assemble symbolic eBPF assembly text into `out_insns`, returning either instruction count
    /// or a structured `ParseDiagnostic` with 1-based line number.
    pub fn assembleDiagnose(source: []const u8, out_insns: []ebpf.Insn) AssembleOutcome {
        var labels: [max_labels]LabelEntry = undefined;
        var label_count: usize = 0;

        var fixups: [ebpf.max_program_insns]PendingFixup = undefined;
        var fixup_count: usize = 0;

        var insn_count: usize = 0;
        var line_no: usize = 0;

        var lines = std.mem.splitScalar(u8, source, '\n');
        while (lines.next()) |raw_line| {
            line_no += 1;
            var stmt = trimSpaces(stripComment(raw_line));
            if (stmt.len == 0) continue;

            // Handle one or more leading `label:` definitions
            while (std.mem.indexOfScalar(u8, stmt, ':')) |colon_idx| {
                const candidate = trimSpaces(stmt[0..colon_idx]);
                if (!isValidLabelName(candidate)) {
                    return .{ .err = .{ .line = line_no, .err = error.UnexpectedToken } };
                }
                for (labels[0..label_count]) |existing| {
                    if (std.mem.eql(u8, existing.name, candidate)) {
                        return .{ .err = .{ .line = line_no, .err = error.DuplicateLabel } };
                    }
                }
                if (label_count >= max_labels) {
                    return .{ .err = .{ .line = line_no, .err = error.TooManyLabels } };
                }
                labels[label_count] = .{ .name = candidate, .pc = insn_count };
                label_count += 1;
                stmt = trimSpaces(stmt[colon_idx + 1 ..]);
                if (stmt.len == 0) break;
            }

            if (stmt.len == 0) continue;

            if (insn_count >= ebpf.max_program_insns) {
                return .{ .err = .{ .line = line_no, .err = error.TooManyInstructions } };
            }
            if (insn_count >= out_insns.len) {
                return .{ .err = .{ .line = line_no, .err = error.BufferTooSmall } };
            }

            const parsed = parseStatement(stmt) catch |err| {
                return .{ .err = .{ .line = line_no, .err = err } };
            };
            out_insns[insn_count] = parsed.insn;
            if (parsed.insn.jumpOffset() != null) {
                fixups[fixup_count] = .{ .insn_idx = insn_count, .label = parsed.fixup_label, .line = line_no };
                fixup_count += 1;
            }
            insn_count += 1;
        }

        if (insn_count == 0) {
            return .{ .err = .{ .line = 1, .err = error.EmptyProgram } };
        }

        // Resolve symbolic branch/jump label targets and numeric slot offsets
        for (fixups[0..fixup_count]) |fx| {
            const label = fx.label orelse {
                const insn = &out_insns[fx.insn_idx];
                const off = ebpf.logicalFromSlotOffset(out_insns[0..insn_count], fx.insn_idx, insn.jumpOffset().?) catch {
                    return .{ .err = .{ .line = fx.line, .err = error.OffsetOutOfRange } };
                };
                insn.* = insn.withJumpOffset(off);
                continue;
            };
            var resolved: ?usize = null;
            for (labels[0..label_count]) |lbl| {
                if (std.mem.eql(u8, lbl.name, label)) {
                    resolved = lbl.pc;
                    break;
                }
            }
            const target_pc = resolved orelse {
                return .{ .err = .{ .line = fx.line, .err = error.UndefinedLabel } };
            };
            const delta: i64 = @as(i64, @intCast(target_pc)) - (@as(i64, @intCast(fx.insn_idx)) + 1);
            if (delta < std.math.minInt(i16) or delta > std.math.maxInt(i16)) {
                return .{ .err = .{ .line = fx.line, .err = error.OffsetOutOfRange } };
            }
            out_insns[fx.insn_idx] = out_insns[fx.insn_idx].withJumpOffset(@intCast(delta));
        }

        return .{ .ok = insn_count };
    }

    pub fn assemble(source: []const u8, out_insns: []ebpf.Insn) AssembleError!usize {
        return switch (assembleDiagnose(source, out_insns)) {
            .ok => |n| n,
            .err => |d| d.err,
        };
    }

    /// Assemble symbolic eBPF text completely at compile time into a fixed-size `[N]Insn` array.
    pub fn comptimeAssemble(comptime source: []const u8) [comptimeCount(source)]ebpf.Insn {
        comptime {
            @setEvalBranchQuota(500_000);
            const n = comptimeCount(source);
            var out: [n]ebpf.Insn = undefined;
            switch (assembleDiagnose(source, &out)) {
                .ok => return out,
                .err => |d| @compileError(std.fmt.comptimePrint(
                    "Corundum comptime assembly failed at line {d}: {s}",
                    .{ d.line, @errorName(d.err) },
                )),
            }
        }
    }

    /// Assemble AND formally verify symbolic eBPF text completely at compile time.
    pub fn comptimeAssembleAndVerify(comptime source: []const u8) [comptimeCount(source)]ebpf.Insn {
        comptime {
            @setEvalBranchQuota(500_000);
            const prog = comptimeAssemble(source);
            ebpf.Verifier.comptimeVerify(&prog);
            return prog;
        }
    }

    fn comptimeCount(comptime source: []const u8) usize {
        comptime {
            @setEvalBranchQuota(500_000);
            var tmp: [ebpf.max_program_insns]ebpf.Insn = undefined;
            return switch (assembleDiagnose(source, &tmp)) {
                .ok => |n| n,
                .err => |d| @compileError(std.fmt.comptimePrint(
                    "Corundum comptime assembly failed at line {d}: {s}",
                    .{ d.line, @errorName(d.err) },
                )),
            };
        }
    }
};

// ============================================================================
// Canonical RFC 9669 Disassembler
// ============================================================================

fn regPrefix(is_64: bool) u8 {
    return if (is_64) 'r' else 'w';
}

fn aluOpSymbol(op: ebpf.AluOp) []const u8 {
    return switch (op) {
        .add => "+=",
        .sub => "-=",
        .mul => "*=",
        .div => "/=",
        .or_op => "|=",
        .and_op => "&=",
        .lsh => "<<=",
        .rsh => ">>=",
        .mod => "%=",
        .xor_op => "^=",
        .mov => "=",
        .arsh => "s>>=",
        .neg => "=-",
        .endian => "endian",
    };
}

fn cmpOpSymbol(op: ebpf.JmpOp) []const u8 {
    return switch (op) {
        .jeq => "==",
        .jne => "!=",
        .jgt => ">",
        .jge => ">=",
        .jlt => "<",
        .jle => "<=",
        .jsgt => "s>",
        .jsge => "s>=",
        .jslt => "s<",
        .jsle => "s<=",
        .jset => "&",
        .ja => "ja",
        .call => "call",
        .exit => "exit",
    };
}

fn memTypeName(size: u2) []const u8 {
    return switch (size) {
        0 => "u8",
        1 => "u16",
        2 => "u32",
        3 => "u64",
    };
}

fn formatMemRef(buf: []u8, base: ebpf.Reg, off: i16, size: u2) std.fmt.BufPrintError![]u8 {
    const ty = memTypeName(size);
    if (off >= 0) {
        return std.fmt.bufPrint(buf, "*({s} *)(r{d} + {d})", .{ ty, @backingInt(base), off });
    } else {
        const mag: i32 = -@as(i32, off);
        return std.fmt.bufPrint(buf, "*({s} *)(r{d} - {d})", .{ ty, @backingInt(base), mag });
    }
}

fn formatJumpOff(buf: []u8, off: i16) std.fmt.BufPrintError![]u8 {
    if (off >= 0) {
        return std.fmt.bufPrint(buf, "+{d}", .{off});
    } else {
        return std.fmt.bufPrint(buf, "{d}", .{off});
    }
}

/// Format instruction `pc` of a program. Jump offsets are printed in 8-byte slots, as LLVM and
/// the kernel print them and as `Assembler` reads them.
pub fn formatProgramInsn(insns: []const ebpf.Insn, pc: usize, buf: []u8) std.fmt.BufPrintError![]u8 {
    const insn = insns[pc];
    const off = insn.jumpOffset() orelse return formatInsnBuf(insn, buf);
    return formatInsnBuf(insn.withJumpOffset(ebpf.slotFromLogicalOffset(insns, pc, off)), buf);
}

/// Format one `Insn` on its own; a jump offset is printed as stored. For the text of a whole
/// program, which `Assembler` reads back exactly, use `formatProgramInsn`.
pub fn formatInsnBuf(insn: ebpf.Insn, buf: []u8) std.fmt.BufPrintError![]u8 {
    var mem_buf: [48]u8 = undefined;
    var off_buf: [16]u8 = undefined;
    return switch (insn) {
        .exit => std.fmt.bufPrint(buf, "exit", .{}),
        .call => |c| std.fmt.bufPrint(buf, "call {d}", .{c.func_id}),
        .jump => |j| blk: {
            const off_s = try formatJumpOff(&off_buf, j.off);
            break :blk std.fmt.bufPrint(buf, "goto {s}", .{off_s});
        },
        .ld_imm64 => |ld| blk: {
            const bits: u64 = @bitCast(ld.imm);
            break :blk std.fmt.bufPrint(buf, "r{d} = 0x{x} ll", .{ @backingInt(ld.dst), bits });
        },
        .bswap => |bs| blk: {
            const mnem = switch (bs.mode) {
                .to_le => switch (bs.width) {
                    .bits16 => "le16",
                    .bits32 => "le32",
                    .bits64 => "le64",
                },
                .to_be => switch (bs.width) {
                    .bits16 => "be16",
                    .bits32 => "be32",
                    .bits64 => "be64",
                },
                .swap => switch (bs.width) {
                    .bits16 => "bswap16",
                    .bits32 => "bswap32",
                    .bits64 => "bswap64",
                },
            };
            const d = @backingInt(bs.dst);
            break :blk std.fmt.bufPrint(buf, "r{d} = {s} r{d}", .{ d, mnem, d });
        },
        .alu_imm => |a| blk: {
            const p = regPrefix(a.is_64);
            const d = @backingInt(a.dst);
            if (a.op == .neg) {
                break :blk std.fmt.bufPrint(buf, "{c}{d} = -{c}{d}", .{ p, d, p, d });
            }
            if (a.op == .endian) {
                const pref = if (a.is_64) "bswap" else "le";
                break :blk std.fmt.bufPrint(buf, "r{d} = {s}{d} r{d}", .{ d, pref, a.imm, d });
            }
            break :blk std.fmt.bufPrint(buf, "{c}{d} {s} {d}", .{ p, d, aluOpSymbol(a.op), a.imm });
        },
        .alu_reg => |a| blk: {
            const p = regPrefix(a.is_64);
            break :blk std.fmt.bufPrint(
                buf,
                "{c}{d} {s} {c}{d}",
                .{ p, @backingInt(a.dst), aluOpSymbol(a.op), p, @backingInt(a.src) },
            );
        },
        .load => |l| blk: {
            const mem_s = try formatMemRef(&mem_buf, l.src, l.off, l.size);
            break :blk std.fmt.bufPrint(buf, "r{d} = {s}", .{ @backingInt(l.dst), mem_s });
        },
        .store_imm => |s| blk: {
            const mem_s = try formatMemRef(&mem_buf, s.dst, s.off, s.size);
            break :blk std.fmt.bufPrint(buf, "{s} = {d}", .{ mem_s, s.imm });
        },
        .store_reg => |s| blk: {
            const mem_s = try formatMemRef(&mem_buf, s.dst, s.off, s.size);
            break :blk std.fmt.bufPrint(buf, "{s} = r{d}", .{ mem_s, @backingInt(s.src) });
        },
        .branch_imm => |b| blk: {
            const off_s = try formatJumpOff(&off_buf, b.off);
            break :blk std.fmt.bufPrint(
                buf,
                "if r{d} {s} {d} goto {s}",
                .{ @backingInt(b.dst), cmpOpSymbol(b.op), b.imm, off_s },
            );
        },
        .branch_reg => |b| blk: {
            const off_s = try formatJumpOff(&off_buf, b.off);
            break :blk std.fmt.bufPrint(
                buf,
                "if r{d} {s} r{d} goto {s}",
                .{ @backingInt(b.dst), cmpOpSymbol(b.op), @backingInt(b.src), off_s },
            );
        },
        .branch32_imm => |b| blk: {
            const off_s = try formatJumpOff(&off_buf, b.off);
            break :blk std.fmt.bufPrint(
                buf,
                "if w{d} {s} {d} goto {s}",
                .{ @backingInt(b.dst), cmpOpSymbol(b.op), b.imm, off_s },
            );
        },
        .branch32_reg => |b| blk: {
            const off_s = try formatJumpOff(&off_buf, b.off);
            break :blk std.fmt.bufPrint(
                buf,
                "if w{d} {s} w{d} goto {s}",
                .{ @backingInt(b.dst), cmpOpSymbol(b.op), @backingInt(b.src), off_s },
            );
        },
    };
}

/// Disassemble a single raw 8-byte (or 16-byte `ld_imm64`) RFC 9669 instruction into `out_buf`.
/// Returns slice written into `out_buf`.
pub fn disassembleSingleRaw(raw_bytes: []const u8, out_buf: []u8) (ebpf.CodecError || std.fmt.BufPrintError)![]u8 {
    if (raw_bytes.len < 8) return error.TruncatedInstruction;
    var slots: [2]ebpf.RawInsn = undefined;
    slots[0] = ebpf.RawInsn.fromBytes(raw_bytes[0..8]);
    const slot_slice = if (raw_bytes.len >= 16) blk: {
        slots[1] = ebpf.RawInsn.fromBytes(raw_bytes[8..16]);
        break :blk slots[0..2];
    } else slots[0..1];

    const dec = try ebpf.decodeOne(slot_slice);
    return formatInsnBuf(dec.insn, out_buf);
}

// ============================================================================
// Unit Tests
// ============================================================================

test "comptime symbolic eBPF assembly with labels, stack, bswap, and ld_imm64" {
    const src =
        \\  ; Read u32 from ctx[0], guard against zero, compute 64-bit result
        \\  r2 = *(u32 *)(r1 + 0)
        \\  if r2 == 0 goto zero_case
        \\  *(u64 *)(r10 - 8) = r2
        \\  r3 = *(u64 *)(r10 - 8)
        \\  r0 = 0x100000000 ll
        \\  r0 /= r3
        \\  r0 = be32 r0
        \\  goto done
        \\zero_case:
        \\  r0 = 0
        \\done:
        \\  exit
    ;

    const prog = comptime Assembler.comptimeAssembleAndVerify(src);
    try std.testing.expectEqual(@as(usize, 10), prog.len);

    // Verify strict non-zero division proof on the comptime-assembled program
    const rep = comptime ebpf.Verifier.comptimeAnalyze(&prog, .{
        .ctx_size = 4,
        .require_proven_nonzero_div = true,
    });
    try std.testing.expectEqual(@as(u16, 8), rep.max_stack_depth);
    try std.testing.expectEqual(@as(usize, 1), rep.proved_nonzero_divs);
    try std.testing.expect(rep.uses_ctx);
}

test "disassemble -> assemble exact round-trip across all instruction kinds" {
    const prog = [_]ebpf.Insn{
        .{ .load = .{ .dst = .r2, .src = .r1, .off = 4, .size = 2 } },
        .{ .alu_imm = .{ .op = .mov, .is_64 = true, .dst = .r3, .imm = -16 } },
        .{ .alu_imm = .{ .op = .neg, .is_64 = false, .dst = .r3, .imm = 0 } },
        .{ .alu_reg = .{ .op = .add, .is_64 = true, .dst = .r2, .src = .r3 } },
        .{ .store_reg = .{ .dst = .r10, .src = .r2, .off = -8, .size = 3 } },
        .{ .store_imm = .{ .dst = .r10, .off = -12, .imm = 99, .size = 2 } },
        .{ .branch32_imm = .{ .op = .jsgt, .dst = .r2, .imm = 5, .off = 2 } },
        .{ .ld_imm64 = .{ .dst = .r0, .imm = -0x1234_5678_9abc } },
        .{ .jump = .{ .off = 2 } },
        .{ .call = .{ .func_id = 5 } },
        .{ .bswap = .{ .dst = .r0, .mode = .swap, .width = .bits64 } },
        .exit,
    };

    var text_buf: [2048]u8 = undefined;
    var pos: usize = 0;
    for (0..prog.len) |pc| {
        const line = try formatProgramInsn(&prog, pc, text_buf[pos..]);
        pos += line.len;
        text_buf[pos] = '\n';
        pos += 1;
    }

    var reassembled: [32]ebpf.Insn = undefined;
    const count = try Assembler.assemble(text_buf[0..pos], &reassembled);
    try std.testing.expectEqual(prog.len, count);
    for (prog, 0..) |expected, i| {
        try std.testing.expectEqual(expected, reassembled[i]);
    }
}

test "assembler reports line-accurate diagnostics on syntax and label errors" {
    var out: [16]ebpf.Insn = undefined;

    const bad_label =
        \\r0 = 1
        \\goto missing_target
        \\exit
    ;
    switch (Assembler.assembleDiagnose(bad_label, &out)) {
        .ok => return error.TestUnexpectedResult,
        .err => |d| {
            try std.testing.expectEqual(@as(usize, 2), d.line);
            try std.testing.expectEqual(error.UndefinedLabel, d.err);
        },
    }

    const dup_label =
        \\lbl:
        \\r0 = 1
        \\lbl:
        \\exit
    ;
    switch (Assembler.assembleDiagnose(dup_label, &out)) {
        .ok => return error.TestUnexpectedResult,
        .err => |d| {
            try std.testing.expectEqual(@as(usize, 3), d.line);
            try std.testing.expectEqual(error.DuplicateLabel, d.err);
        },
    }
}

test "verifier rejects pointer offsets pushed past i64 by a 64-bit constant instead of overflowing" {
    // Each program adds or subtracts a full-width constant to a pointer whose
    // tracked offset is already non-zero. The offset sum must be computed
    // without overflowing; the resulting pointer is unbounded and the
    // dereference must be rejected.
    const sources = [_][]const u8{
        // ctx pointer + huge constant (dst is the pointer)
        \\  r1 += 8
        \\  r2 = 0x7fffffffffffffff ll
        \\  r1 += r2
        \\  r0 = *(u8 *)(r1 + 0)
        \\  exit
        ,
        // huge constant + ctx pointer (src is the pointer)
        \\  r1 += 8
        \\  r2 = 0x7fffffffffffffff ll
        \\  r2 += r1
        \\  r0 = *(u8 *)(r2 + 0)
        \\  exit
        ,
        // stack pointer below zero minus INT64_MIN
        \\  r3 = r10
        \\  r3 += -8
        \\  r2 = 0x8000000000000000 ll
        \\  r3 += r2
        \\  r0 = *(u8 *)(r3 + 0)
        \\  exit
        ,
        \\  r3 = r10
        \\  r3 += -8
        \\  r2 = 0x7fffffffffffffff ll
        \\  r3 -= r2
        \\  r3 -= r2
        \\  r0 = *(u8 *)(r3 + 0)
        \\  exit
        ,
    };
    for (sources) |src| {
        var out: [16]ebpf.Insn = undefined;
        const n = try Assembler.assemble(src, &out);
        try std.testing.expect(std.meta.isError(ebpf.Verifier.verifyWithOptions(out[0..n], .{ .ctx_size = 64 })));
    }
}
