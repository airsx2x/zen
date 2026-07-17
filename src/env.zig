//! .env 文件解析与序列化。
//!
//! 支持的语法子集（详见 plan.md）：
//! - 基本 kv、行首/行内注释、双/单引号、export 前缀、空值、多行值、转义
//! - 不做变量插值（`$VAR` 按字面字符）
//! - 序列化为规范化输出（不保留注释/空行）

const std = @import("std");
const Io = std.Io;

pub const QuoteStyle = enum { none, double, single };

pub const Entry = struct {
    key: []const u8,
    value: []const u8,
    quote: QuoteStyle,
    exported: bool,
};

pub const EnvFile = struct {
    entries: []Entry,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *EnvFile) void {
        self.arena.deinit();
    }
};

pub const ParseError = error{
    SpaceInKey,
    InvalidKey,
    EmptyKey,
    UnterminatedString,
    OutOfMemory,
};

/// 解析 .env 内容。所有内存归 EnvFile.arena 拥有，调用方 deinit。
pub fn parse(parent_allocator: std.mem.Allocator, content: []const u8) ParseError!EnvFile {
    var arena = std.heap.ArenaAllocator.init(parent_allocator);
    errdefer arena.deinit();
    const allocator = arena.allocator();

    var entries: std.ArrayList(Entry) = .empty;

    var i: usize = 0;
    while (i < content.len) {
        // 跳过行首空白
        while (i < content.len and (content[i] == ' ' or content[i] == '\t')) i += 1;

        if (i >= content.len) break;
        if (content[i] == '\n' or content[i] == '\r') {
            // 空行
            i += 1;
            if (i < content.len and content[i - 1] == '\r' and content[i] == '\n') i += 1;
            continue;
        }
        if (content[i] == '#') {
            // 行首注释，跳到行尾
            while (i < content.len and content[i] != '\n') i += 1;
            continue;
        }

        // 可选 export 前缀
        var exported = false;
        const export_kw = "export ";
        if (i + export_kw.len <= content.len and std.mem.eql(u8, content[i .. i + export_kw.len], export_kw)) {
            exported = true;
            i += export_kw.len;
            // 跳过 export 后的多余空白
            while (i < content.len and (content[i] == ' ' or content[i] == '\t')) i += 1;
        }

        // 解析键名：到 '=' 为止，不允许空格
        const key_start = i;
        while (i < content.len and content[i] != '=' and content[i] != ' ' and content[i] != '\t' and content[i] != '\n' and content[i] != '\r') i += 1;

        if (i == key_start) return error.EmptyKey;
        if (i < content.len and (content[i] == ' ' or content[i] == '\t')) return error.SpaceInKey;
        if (i >= content.len or content[i] != '=') return error.InvalidKey;

        const key = content[key_start..i];
        // 校验键名：[A-Za-z_][A-Za-z0-9_.-]*
        if (!isValidKeyFirstChar(key[0])) return error.InvalidKey;
        for (key[1..]) |c| {
            if (!isValidKeyChar(c)) return error.InvalidKey;
        }

        i += 1; // 跳过 '='

        // 跳过等号后的空白（仅对无引号值有意义；引号值保留引号内空白）
        while (i < content.len and (content[i] == ' ' or content[i] == '\t')) i += 1;

        // 解析值
        var value: []u8 = undefined;
        var quote: QuoteStyle = undefined;

        if (i < content.len and content[i] == '"') {
            quote = .double;
            value = try parseQuoted(allocator, content, &i, '"');
        } else if (i < content.len and content[i] == '\'') {
            quote = .single;
            value = try parseQuoted(allocator, content, &i, '\'');
        } else {
            quote = .none;
            // 无引号值：到行尾结束；行内注释需前置空白（" #" 或 "\t#"）
            const val_start = i;
            while (i < content.len and content[i] != '\n' and content[i] != '\r') i += 1;
            // 从前往后找第一个前置空白的 '#' 作为注释起点
            var val_end = i;
            var j: usize = val_start + 1;
            while (j < i) : (j += 1) {
                if ((content[j - 1] == ' ' or content[j - 1] == '\t') and content[j] == '#') {
                    val_end = j - 1;
                    break;
                }
            }
            // 去除值尾部空白
            while (val_end > val_start and (content[val_end - 1] == ' ' or content[val_end - 1] == '\t')) val_end -= 1;
            value = try allocator.dupe(u8, content[val_start..val_end]);
        }

        // 跳过引号后的行内注释和行尾
        if (quote != .none) {
            // 跳过空白
            while (i < content.len and (content[i] == ' ' or content[i] == '\t')) i += 1;
            // 若遇到 #，跳到行尾
            if (i < content.len and content[i] == '#') {
                while (i < content.len and content[i] != '\n') i += 1;
            }
        }

        // 消费行尾换行
        if (i < content.len and content[i] == '\r') i += 1;
        if (i < content.len and content[i] == '\n') i += 1;

        try entries.append(allocator, .{
            .key = try allocator.dupe(u8, key),
            .value = value,
            .quote = quote,
            .exported = exported,
        });
    }

    return .{
        .entries = try entries.toOwnedSlice(allocator),
        .arena = arena,
    };
}

fn isValidKeyFirstChar(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z') or c == '_';
}

fn isValidKeyChar(c: u8) bool {
    return isValidKeyFirstChar(c) or (c >= '0' and c <= '9') or c == '.' or c == '-';
}

/// 解析引号值（双引号处理转义，单引号字面）。i 指向开引号，返回时指向闭引号后。
fn parseQuoted(allocator: std.mem.Allocator, content: []const u8, i_ptr: *usize, quote_char: u8) ParseError![]u8 {
    var i = i_ptr.*;
    std.debug.assert(content[i] == quote_char);
    i += 1; // 跳过开引号

    var buf: std.ArrayList(u8) = .empty;

    while (i < content.len) {
        const c = content[i];
        if (quote_char == '"' and c == '\\') {
            // 双引号转义
            i += 1;
            if (i >= content.len) return error.UnterminatedString;
            const esc = content[i];
            const out: u8 = switch (esc) {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '\\' => '\\',
                '"' => '"',
                else => esc, // 未知转义，保留字面字符（去反斜杠）
            };
            try buf.append(allocator, out);
            i += 1;
        } else if (c == quote_char) {
            // 闭引号
            i += 1;
            i_ptr.* = i;
            return try buf.toOwnedSlice(allocator);
        } else {
            try buf.append(allocator, c);
            i += 1;
        }
    }

    return error.UnterminatedString;
}

/// 序列化为规范化文本。不输出注释/空行；引号按值内容决定。
pub fn serialize(writer: *Io.Writer, entries: []const Entry) Io.Writer.Error!void {
    for (entries, 0..) |entry, idx| {
        if (idx > 0) try writer.writeByte('\n');
        if (entry.exported) try writer.writeAll("export ");
        try writer.writeAll(entry.key);
        try writer.writeByte('=');
        try writeValue(writer, entry);
    }
}

fn writeValue(writer: *Io.Writer, entry: Entry) Io.Writer.Error!void {
    const value = entry.value;
    // 决定是否需要双引号
    const needs_quote = valueNeedsQuote(value);

    if (!needs_quote) {
        try writer.writeAll(value);
        return;
    }

    // 用双引号 + 转义
    try writer.writeByte('"');
    for (value) |c| {
        switch (c) {
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            '\\' => try writer.writeAll("\\\\"),
            '"' => try writer.writeAll("\\\""),
            else => try writer.writeByte(c),
        }
    }
    try writer.writeByte('"');
}

fn valueNeedsQuote(value: []const u8) bool {
    if (value.len == 0) return true; // 空值用 ""
    for (value) |c| {
        if (c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == '"' or c == '\'' or c == '#' or c == '$') return true;
    }
    return false;
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

const testing = std.testing;

fn parseForTest(content: []const u8) !EnvFile {
    return parse(testing.allocator, content);
}

test "基本 kv" {
    var env = try parseForTest("KEY=value\n");
    defer env.deinit();
    try testing.expectEqual(@as(usize, 1), env.entries.len);
    try testing.expectEqualStrings("KEY", env.entries[0].key);
    try testing.expectEqualStrings("value", env.entries[0].value);
    try testing.expectEqual(QuoteStyle.none, env.entries[0].quote);
    try testing.expect(!env.entries[0].exported);
}

test "行首注释跳过" {
    var env = try parseForTest("# header\nKEY=value\n");
    defer env.deinit();
    try testing.expectEqual(@as(usize, 1), env.entries.len);
    try testing.expectEqualStrings("KEY", env.entries[0].key);
}

test "行内注释（前置空白）" {
    var env = try parseForTest("KEY=value # comment\n");
    defer env.deinit();
    try testing.expectEqualStrings("value", env.entries[0].value);
}

test "行内注释（无前置空白，# 入值）" {
    var env = try parseForTest("KEY=value#comment\n");
    defer env.deinit();
    try testing.expectEqualStrings("value#comment", env.entries[0].value);
}

test "双引号含空格" {
    var env = try parseForTest("KEY=\"value with spaces\"\n");
    defer env.deinit();
    try testing.expectEqualStrings("value with spaces", env.entries[0].value);
    try testing.expectEqual(QuoteStyle.double, env.entries[0].quote);
}

test "单引号字面（含 $）" {
    var env = try parseForTest("PASSWORD='pas$word'\n");
    defer env.deinit();
    try testing.expectEqualStrings("pas$word", env.entries[0].value);
    try testing.expectEqual(QuoteStyle.single, env.entries[0].quote);
}

test "export 前缀" {
    var env = try parseForTest("export KEY=value\n");
    defer env.deinit();
    try testing.expect(env.entries[0].exported);
    try testing.expectEqualStrings("KEY", env.entries[0].key);
}

test "空行跳过" {
    var env = try parseForTest("\n\nKEY=value\n\n");
    defer env.deinit();
    try testing.expectEqual(@as(usize, 1), env.entries.len);
}

test "双引号转义" {
    var env = try parseForTest("KEY=\"line1\\nline2\\ttab\\\\slash\\\"quote\"\n");
    defer env.deinit();
    const expected = "line1\nline2\ttab\\slash\"quote";
    try testing.expectEqualStrings(expected, env.entries[0].value);
}

test "三种空值形式" {
    var env = try parseForTest("A=\nB=\"\"\nC=''\n");
    defer env.deinit();
    try testing.expectEqual(@as(usize, 3), env.entries.len);
    try testing.expectEqualStrings("", env.entries[0].value);
    try testing.expectEqualStrings("", env.entries[1].value);
    try testing.expectEqualStrings("", env.entries[2].value);
    try testing.expectEqual(QuoteStyle.none, env.entries[0].quote);
    try testing.expectEqual(QuoteStyle.double, env.entries[1].quote);
    try testing.expectEqual(QuoteStyle.single, env.entries[2].quote);
}

test "多行双引号值" {
    var env = try parseForTest("KEY=\"line1\nline2\"\n");
    defer env.deinit();
    try testing.expectEqualStrings("line1\nline2", env.entries[0].value);
}

test "多行单引号值" {
    var env = try parseForTest("KEY='line1\nline2'\n");
    defer env.deinit();
    try testing.expectEqualStrings("line1\nline2", env.entries[0].value);
}

test "引号内 # 字面" {
    var env = try parseForTest("KEY=\"a#b\"\n");
    defer env.deinit();
    try testing.expectEqualStrings("a#b", env.entries[0].value);
}

test "键前空白" {
    var env = try parseForTest("  KEY=value\n");
    defer env.deinit();
    try testing.expectEqualStrings("KEY", env.entries[0].key);
}

test "等号后空白" {
    var env = try parseForTest("KEY=   value\n");
    defer env.deinit();
    try testing.expectEqualStrings("value", env.entries[0].value);
}

test "错误：键含空格" {
    try testing.expectError(error.SpaceInKey, parseForTest("KEY = value\n"));
}

test "错误：键首字符为数字" {
    try testing.expectError(error.InvalidKey, parseForTest("123KEY=value\n"));
}

test "错误：引号未闭合" {
    try testing.expectError(error.UnterminatedString, parseForTest("KEY=\"unclosed\n"));
}

test "错误：空键名" {
    try testing.expectError(error.EmptyKey, parseForTest("=value\n"));
}

test "序列化往返" {
    const input = "KEY=value\nexport DB=\"postgres://host\"\nEMPTY=\"\"\n";
    var env1 = try parseForTest(input);
    defer env1.deinit();

    // 序列化到固定 buffer（Io.Writer.fixed 满了返回 WriteFailed）
    var buf: [512]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try serialize(&fw, env1.entries);
    const serialized = buf[0..fw.end];

    // 重新解析
    var env2 = try parseForTest(serialized);
    defer env2.deinit();

    try testing.expectEqual(env1.entries.len, env2.entries.len);
    for (env1.entries, env2.entries) |a, b| {
        try testing.expectEqualStrings(a.key, b.key);
        try testing.expectEqualStrings(a.value, b.value);
        try testing.expectEqual(a.exported, b.exported);
    }
}
