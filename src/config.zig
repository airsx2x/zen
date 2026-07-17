//! .zen/config.toml 读写（TOML 极简子集）。
//!
//! 支持的语法：
//! - 顶层 `key = value`（string / integer / string array）
//! - `[section]` 表头（仅 `kdf_params` 合法）
//! - 整行 `#` 注释 + 行尾 ` #` 注释
//! - 等号两侧任意空格
//! - 数组尾逗号容错
//!
//! 不支持：点号键、嵌套表、inline table、多行数组、float/bool、字符串转义。

const std = @import("std");
const Io = std.Io;

pub const Config = struct {
    environments: []const []const u8,
    current: []const u8,
    cipher: []const u8,
    kdf: []const u8,
    kdf_params_iterations: u32,

    /// 默认值（zen init 用）。内存归传入的 allocator。
    pub fn default(allocator: std.mem.Allocator) !Config {
        // 注意：每个字符串和数组都要单独 allocator 分配，deinit 才能正确释放。
        var envs = try allocator.alloc([]const u8, 1);
        envs[0] = try allocator.dupe(u8, "dev");
        return .{
            .environments = envs,
            .current = try allocator.dupe(u8, "dev"),
            .cipher = try allocator.dupe(u8, "chacha20-poly1305"),
            .kdf = try allocator.dupe(u8, "pbkdf2-sha256"),
            .kdf_params_iterations = 200_000,
        };
    }

    /// 释放所有内存（假设所有字段均由 allocator 分配）。
    pub fn deinit(self: *Config, allocator: std.mem.Allocator) void {
        for (self.environments) |e| allocator.free(e);
        allocator.free(self.environments);
        allocator.free(self.current);
        allocator.free(self.cipher);
        allocator.free(self.kdf);
    }
};

pub const ParseError = error{
    UnterminatedString,
    UnterminatedArray,
    InvalidInteger,
    UnsupportedValueType,
    DuplicateKey,
    TopLevelKeyAfterSection,
    MissingEquals,
    InvalidSection,
    UnknownSection,
    MissingRequiredField,
    CurrentNotInEnvironments,
    OutOfMemory,
};

/// 解析 TOML 内容。语法+类型+业务校验一并完成。
/// 内部用 arena 解析，成功后用 `allocator` 复制结果返回，错误路径零泄漏。
pub fn parse(allocator: std.mem.Allocator, content: []const u8) ParseError!Config {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var envs: ?[]const []const u8 = null;
    var current: ?[]const u8 = null;
    var cipher: ?[]const u8 = null;
    var kdf: ?[]const u8 = null;
    var iterations: ?u32 = null;

    var seen_environments = false;
    var seen_current = false;
    var seen_cipher = false;
    var seen_kdf = false;
    var seen_iterations = false;
    var in_section = false; // 进入 [kdf_params] 后为 true

    var it = std.mem.splitScalar(u8, content, '\n');
    var line_no: usize = 0;
    while (it.next()) |raw_line| {
        line_no += 1;
        var line = std.mem.trimEnd(u8, raw_line, "\r");
        line = std.mem.trim(u8, line, " \t");

        if (line.len == 0) continue;
        if (line[0] == '#') continue;

        // 表头 [section]
        if (line[0] == '[') {
            if (line.len < 3 or line[line.len - 1] != ']') return error.InvalidSection;
            const section = line[1 .. line.len - 1];
            if (!std.mem.eql(u8, section, "kdf_params")) return error.UnknownSection;
            in_section = true;
            continue;
        }

        // kv: key = value
        const eq_idx = std.mem.indexOfScalar(u8, line, '=') orelse return error.MissingEquals;
        const key = std.mem.trim(u8, line[0..eq_idx], " \t");
        if (key.len == 0) return error.MissingEquals;
        // 校验 key 字符
        for (key) |c| {
            if (!((c >= 'a' and c <= 'z') or c == '_')) return error.InvalidSection;
        }

        var value_part = std.mem.trim(u8, line[eq_idx + 1 ..], " \t");
        // 剥离行尾注释（仅对非字符串值；字符串值在解析时处理注释）
        value_part = stripTrailingComment(value_part);

        if (in_section) {
            if (std.mem.eql(u8, key, "iterations")) {
                if (seen_iterations) return error.DuplicateKey;
                iterations = try parseInteger(value_part);
                seen_iterations = true;
            } else {
                return error.UnknownSection;
            }
        } else {
            if (std.mem.eql(u8, key, "environments")) {
                if (seen_environments) return error.DuplicateKey;
                envs = try parseStringArray(a, value_part);
                seen_environments = true;
            } else if (std.mem.eql(u8, key, "current")) {
                if (seen_current) return error.DuplicateKey;
                current = try parseString(a, value_part);
                seen_current = true;
            } else if (std.mem.eql(u8, key, "cipher")) {
                if (seen_cipher) return error.DuplicateKey;
                cipher = try parseString(a, value_part);
                seen_cipher = true;
            } else if (std.mem.eql(u8, key, "kdf")) {
                if (seen_kdf) return error.DuplicateKey;
                kdf = try parseString(a, value_part);
                seen_kdf = true;
            } else {
                return error.UnknownSection;
            }
        }
    }

    // 业务校验：必需字段
    if (!seen_environments or !seen_current or !seen_cipher or !seen_kdf or !seen_iterations) {
        return error.MissingRequiredField;
    }
    const e = envs.?;
    const c = current.?;
    // current ∈ environments
    var found = false;
    for (e) |env| {
        if (std.mem.eql(u8, env, c)) {
            found = true;
            break;
        }
    }
    if (!found) return error.CurrentNotInEnvironments;

    // 成功：用调用方 allocator 复制一份返回
    var out_envs = try allocator.alloc([]const u8, e.len);
    errdefer allocator.free(out_envs);
    for (e, 0..) |env, idx| {
        out_envs[idx] = try allocator.dupe(u8, env);
    }
    errdefer {
        for (out_envs) |env| allocator.free(env);
        allocator.free(out_envs);
    }
    return .{
        .environments = out_envs,
        .current = try allocator.dupe(u8, c),
        .cipher = try allocator.dupe(u8, cipher.?),
        .kdf = try allocator.dupe(u8, kdf.?),
        .kdf_params_iterations = iterations.?,
    };
}

/// 剥离行尾注释：找第一个前置空白的 '#'。
/// 注意：若值以 '"' 开头，需跳过引号内的 '#'。
fn stripTrailingComment(value: []const u8) []const u8 {
    if (value.len == 0) return value;
    if (value[0] == '"') {
        // 字符串：找闭引号
        var i: usize = 1;
        while (i < value.len) : (i += 1) {
            if (value[i] == '\\' and i + 1 < value.len) {
                i += 1; // 跳过转义
                continue;
            }
            if (value[i] == '"') {
                // 闭引号后剩余部分可能有注释
                const rest = value[i + 1 ..];
                const trimmed = std.mem.trim(u8, rest, " \t");
                if (trimmed.len > 0 and trimmed[0] == '#') {
                    return value[0 .. i + 1];
                }
                return value;
            }
        }
        return value; // 未闭合，让 parseString 报错
    }
    if (value[0] == '[') {
        // 数组：找闭 ']'
        if (std.mem.indexOfScalar(u8, value, ']')) |br| {
            return value[0 .. br + 1];
        }
        return value;
    }
    // 整数或其他：找 " #" 或 "\t#"
    var j: usize = 1;
    while (j < value.len) : (j += 1) {
        if ((value[j - 1] == ' ' or value[j - 1] == '\t') and value[j] == '#') {
            return value[0 .. j - 1];
        }
    }
    return value;
}

fn parseString(allocator: std.mem.Allocator, value: []const u8) ParseError![]const u8 {
    if (value.len < 2 or value[0] != '"' or value[value.len - 1] != '"') return error.UnsupportedValueType;
    // 简单转义：支持 \" 和 \\
    var buf: std.ArrayList(u8) = .empty;
    var i: usize = 1;
    while (i < value.len - 1) : (i += 1) {
        if (value[i] == '\\' and i + 1 < value.len - 1) {
            const next = value[i + 1];
            if (next == '"' or next == '\\') {
                try buf.append(allocator, next);
                i += 1;
                continue;
            }
        }
        try buf.append(allocator, value[i]);
    }
    return try buf.toOwnedSlice(allocator);
}

fn parseInteger(value: []const u8) ParseError!u32 {
    if (value.len == 0) return error.InvalidInteger;
    return std.fmt.parseInt(u32, value, 10) catch return error.InvalidInteger;
}

fn parseStringArray(allocator: std.mem.Allocator, value: []const u8) ParseError![]const []const u8 {
    if (value.len < 2 or value[0] != '[' or value[value.len - 1] != ']') return error.UnterminatedArray;
    const inner = value[1 .. value.len - 1];
    var result: std.ArrayList([]const u8) = .empty;

    var i: usize = 0;
    while (i < inner.len) {
        // 跳过空白和逗号
        while (i < inner.len and (inner[i] == ' ' or inner[i] == '\t' or inner[i] == ',')) i += 1;
        if (i >= inner.len) break;

        if (inner[i] != '"') return error.UnsupportedValueType;
        // 找闭引号
        var j: usize = i + 1;
        while (j < inner.len) : (j += 1) {
            if (inner[j] == '\\' and j + 1 < inner.len) {
                j += 1;
                continue;
            }
            if (inner[j] == '"') break;
        }
        if (j >= inner.len) return error.UnterminatedString;
        // 简单复制，不处理转义（config 的 environments 都是标识符）
        const elem = try allocator.dupe(u8, inner[i + 1 .. j]);
        try result.append(allocator, elem);
        i = j + 1;
    }

    return try result.toOwnedSlice(allocator);
}

/// 序列化为 TOML 文本。
pub fn serialize(writer: *Io.Writer, cfg: Config) Io.Writer.Error!void {
    // environments
    try writer.writeAll("environments = [");
    for (cfg.environments, 0..) |e, idx| {
        if (idx > 0) try writer.writeAll(", ");
        try writer.writeByte('"');
        try writer.writeAll(e);
        try writer.writeByte('"');
    }
    try writer.writeAll("]\n");

    try writer.print("current = \"{s}\"\n", .{cfg.current});
    try writer.print("cipher = \"{s}\"\n", .{cfg.cipher});
    try writer.print("kdf = \"{s}\"\n", .{cfg.kdf});
    try writer.writeByte('\n');
    try writer.writeAll("[kdf_params]\n");
    try writer.print("iterations = {d}\n", .{cfg.kdf_params_iterations});
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

const testing = std.testing;

const canonical_toml =
    \\environments = ["dev", "staging", "production"]
    \\current = "dev"
    \\cipher = "chacha20-poly1305"
    \\kdf = "pbkdf2-sha256"
    \\
    \\[kdf_params]
    \\iterations = 200000
    \\
;

fn freeConfig(cfg: *Config) void {
    cfg.deinit(testing.allocator);
}

test "canonical 完整解析" {
    var cfg = try parse(testing.allocator, canonical_toml);
    defer freeConfig(&cfg);
    try testing.expectEqual(@as(usize, 3), cfg.environments.len);
    try testing.expectEqualStrings("dev", cfg.environments[0]);
    try testing.expectEqualStrings("staging", cfg.environments[1]);
    try testing.expectEqualStrings("production", cfg.environments[2]);
    try testing.expectEqualStrings("dev", cfg.current);
    try testing.expectEqualStrings("chacha20-poly1305", cfg.cipher);
    try testing.expectEqualStrings("pbkdf2-sha256", cfg.kdf);
    try testing.expectEqual(@as(u32, 200000), cfg.kdf_params_iterations);
}

test "空数组 + current 不在 environments → 错误" {
    const input = "environments = []\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.CurrentNotInEnvironments, parse(testing.allocator, input));
}

test "单元素数组" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqual(@as(usize, 1), cfg.environments.len);
    try testing.expectEqualStrings("dev", cfg.environments[0]);
}

test "数组尾逗号容错" {
    const input = "environments = [\"dev\", \"staging\",]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqual(@as(usize, 2), cfg.environments.len);
}

test "等号两侧空格容错" {
    const input = "environments=[\"dev\"]\ncurrent  =  \"dev\"\ncipher=\"c\"\nkdf=\"k\"\n\n[kdf_params]\niterations=1\n";
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqualStrings("dev", cfg.current);
}

test "整行 + 行尾注释" {
    const input =
        \\# header comment
        \\environments = ["dev"] # envs
        \\current = "dev" # current env
        \\cipher = "c"
        \\kdf = "k"
        \\
        \\[kdf_params]
        \\iterations = 1 # iter
        \\
    ;
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqualStrings("dev", cfg.current);
    try testing.expectEqual(@as(u32, 1), cfg.kdf_params_iterations);
}

test "空行容错" {
    const input =
        \\
        \\environments = ["dev"]
        \\
        \\current = "dev"
        \\
        \\cipher = "c"
        \\kdf = "k"
        \\
        \\[kdf_params]
        \\
        \\iterations = 1
        \\
    ;
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqualStrings("dev", cfg.current);
}

test "整数边界（0 和大数）" {
    const input0 = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 0\n";
    var cfg0 = try parse(testing.allocator, input0);
    defer freeConfig(&cfg0);
    try testing.expectEqual(@as(u32, 0), cfg0.kdf_params_iterations);

    const input_big = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 999999999\n";
    var cfg_big = try parse(testing.allocator, input_big);
    defer freeConfig(&cfg_big);
    try testing.expectEqual(@as(u32, 999999999), cfg_big.kdf_params_iterations);
}

test "round-trip：parse → serialize → parse 语义相等" {
    var cfg1 = try parse(testing.allocator, canonical_toml);
    defer freeConfig(&cfg1);

    var buf: [512]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try serialize(&fw, cfg1);
    const serialized = buf[0..fw.end];

    var cfg2 = try parse(testing.allocator, serialized);
    defer freeConfig(&cfg2);

    try testing.expectEqual(cfg1.environments.len, cfg2.environments.len);
    for (cfg1.environments, cfg2.environments) |a, b| {
        try testing.expectEqualStrings(a, b);
    }
    try testing.expectEqualStrings(cfg1.current, cfg2.current);
    try testing.expectEqualStrings(cfg1.cipher, cfg2.cipher);
    try testing.expectEqualStrings(cfg1.kdf, cfg2.kdf);
    try testing.expectEqual(cfg1.kdf_params_iterations, cfg2.kdf_params_iterations);
}

test "序列化格式校验" {
    var cfg = try parse(testing.allocator, canonical_toml);
    defer freeConfig(&cfg);

    var buf: [512]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try serialize(&fw, cfg);
    const out = buf[0..fw.end];

    try testing.expect(std.mem.indexOf(u8, out, "environments = [") != null);
    try testing.expect(std.mem.indexOf(u8, out, "[kdf_params]") != null);
    try testing.expect(std.mem.indexOf(u8, out, "iterations = 200000") != null);
}

test "特殊字符值（含连字符）" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"chacha20-poly1305\"\nkdf = \"pbkdf2-sha256\"\n\n[kdf_params]\niterations = 1\n";
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqualStrings("chacha20-poly1305", cfg.cipher);
    try testing.expectEqualStrings("pbkdf2-sha256", cfg.kdf);
}

test "environments 顺序保持" {
    const input = "environments = [\"production\", \"dev\", \"staging\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    var cfg = try parse(testing.allocator, input);
    defer freeConfig(&cfg);
    try testing.expectEqualStrings("production", cfg.environments[0]);
    try testing.expectEqualStrings("dev", cfg.environments[1]);
    try testing.expectEqualStrings("staging", cfg.environments[2]);
}

test "错误：缺等号" {
    const input = "environments [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.MissingEquals, parse(testing.allocator, input));
}

test "错误：字符串未闭合" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.UnsupportedValueType, parse(testing.allocator, input));
}

test "错误：数组未闭合" {
    const input = "environments = [\"dev\", \"staging\"\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.UnterminatedArray, parse(testing.allocator, input));
}

test "错误：重复键" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncurrent = \"prod\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.DuplicateKey, parse(testing.allocator, input));
}

test "错误：整数字段非整数" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = abc\n";
    try testing.expectError(error.InvalidInteger, parse(testing.allocator, input));
}

test "错误：顶层 kv 在 section 之后" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\nother = 2\n";
    try testing.expectError(error.UnknownSection, parse(testing.allocator, input));
}

test "错误：缺必需字段" {
    const input = "environments = [\"dev\"]\ncurrent = \"dev\"\ncipher = \"c\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.MissingRequiredField, parse(testing.allocator, input));
}

test "错误：current 不在 environments 中" {
    const input = "environments = [\"dev\"]\ncurrent = \"prod\"\ncipher = \"c\"\nkdf = \"k\"\n\n[kdf_params]\niterations = 1\n";
    try testing.expectError(error.CurrentNotInEnvironments, parse(testing.allocator, input));
}

test "default() 生成合法配置" {
    var cfg = try Config.default(testing.allocator);
    defer freeConfig(&cfg);
    try testing.expectEqual(@as(usize, 1), cfg.environments.len);
    try testing.expectEqualStrings("dev", cfg.environments[0]);
    try testing.expectEqualStrings("dev", cfg.current);
    try testing.expectEqual(@as(u32, 200_000), cfg.kdf_params_iterations);

    // default 应能被 serialize → parse 往返
    var buf: [256]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try serialize(&fw, cfg);
    var cfg2 = try parse(testing.allocator, buf[0..fw.end]);
    defer freeConfig(&cfg2);
    try testing.expectEqualStrings(cfg.current, cfg2.current);
}
